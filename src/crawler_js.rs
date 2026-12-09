//! Crawler JavaScript professionnel : parsing AST oxc, templates, sourcemaps, fallback regex

use once_cell::sync::Lazy;
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_parser::{Parser, ParserReturn};
use oxc_span::SourceType;
use regex::Regex;
use std::collections::HashSet;
use url::Url;
use base64::Engine;

// `Lazy<Option<Regex>>` plutôt que `.expect()` : un pattern invalide désactive le
// fallback regex au lieu de paniquer (clippy::expect_used, voir AUDIT.md).
static URL_ABSOLUTE_REGEX: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r#"https?://[^\s"'`<>)}\]]{3,300}"#).ok());
static URL_PATH_REGEX: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r#"["'`](/[^\s"'`<>)}\]]{2,300})["'`]"#).ok());

const IGNORED_EXTENSIONS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".css"
];

const IGNORED_SCHEMES: &[&str] = &["data:", "blob:", "mailto:", "javascript:", "tel:"];

const INTERESTING_KEYWORDS: &[&str] = &["api", "v1", "v2", "v3", "graphql", "rest", "internal", "admin", "endpoint"];

pub struct JsCrawler;

impl JsCrawler {
    /// Point d'entrée : extraire URLs depuis code JS
    pub fn extract_urls(js_code: &str, base_url: &str) -> Result<Vec<String>, String> {
        let mut urls = HashSet::new();

        // Sourcemaps
        if let Some(idx) = js_code.rfind("//# sourceMappingURL=") {
            let tail = js_code
                .get(idx + "//# sourceMappingURL=".len()..)
                .unwrap_or("");
            let target = tail.lines().next().unwrap_or("").trim();
            if let Some(map) = Self::decode_inline_sourcemap(target) {
                urls.extend(Self::extract_sourcemap_sources(&map));
            } else if !target.is_empty() {
                urls.insert(target.to_string());
            }
        }

        // Tentative parsing AST
        match Self::parse_ast(js_code) {
            Ok(ast_urls) => {
                urls.extend(ast_urls);
            }
            Err(_) => {
                // Fallback regex si parse échoue
                urls.extend(Self::extract_urls_regex(js_code));
            }
        }

        // Résoudre les URLs
        let resolved: Vec<String> = urls
            .into_iter()
            .filter_map(|u| Self::resolve_url(&u, base_url).ok())
            .filter(|u| Self::should_keep(u))
            .collect();

        Ok(resolved)
    }

    fn parse_ast(js_code: &str) -> Result<Vec<String>, String> {
        let allocator = Allocator::default();
        let source_type = SourceType::default().with_module(true);
        
        let ParserReturn { program, errors, .. } = Parser::new(&allocator, js_code, source_type).parse();

        if !errors.is_empty() {
            return Err("Parse errors".to_string());
        }

        let mut visitor = UrlVisitor::new();
        visitor.visit_program(&program);

        Ok(visitor.urls)
    }

    fn extract_urls_regex(js_code: &str) -> Vec<String> {
        let mut urls = Vec::new();

        // Regex 1 : URLs absolues http(s)://
        if let Some(url_abs) = URL_ABSOLUTE_REGEX.as_ref() {
            for cap in url_abs.find_iter(js_code) {
                urls.push(cap.as_str().to_string());
            }
        }

        // Regex 2 : Chemins entre quotes commençant par /
        if let Some(url_path) = URL_PATH_REGEX.as_ref() {
            for cap in url_path.captures_iter(js_code) {
                if let Some(path) = cap.get(1) {
                    urls.push(path.as_str().to_string());
                }
            }
        }

        urls
    }

    fn resolve_url(candidate: &str, base_url: &str) -> Result<String, String> {
        let trimmed = candidate.trim();

        // Absolu
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            return Ok(trimmed.to_string());
        }

        // Racine
        if trimmed.starts_with('/') {
            if let Ok(base) = Url::parse(base_url) {
                if let Some(host) = base.host_str() {
                    let port = base.port().map(|p| format!(":{p}")).unwrap_or_default();
                    return Ok(format!("{}://{}{}{}", base.scheme(), host, port, trimmed));
                }
            }
        }

        // Relatif
        if let Ok(base) = Url::parse(base_url) {
            if let Ok(resolved) = base.join(trimmed) {
                return Ok(resolved.to_string());
            }
        }

        Err("Cannot resolve".to_string())
    }

    fn should_keep(url: &str) -> bool {
        let lower = url.to_lowercase();

        // Longueur
        if lower.len() < 3 || lower.len() > 300 {
            return false;
        }

        // Schemes ignorés
        for scheme in IGNORED_SCHEMES {
            if lower.starts_with(scheme) {
                return false;
            }
        }

        // Ancres
        if lower.starts_with('#') {
            return false;
        }

        // Extensions ignorées
        for ext in IGNORED_EXTENSIONS {
            if lower.ends_with(ext) {
                return false;
            }
        }

        // Garder si contient /, http, ou keywords
        lower.contains('/')
            || lower.starts_with("http")
            || INTERESTING_KEYWORDS.iter().any(|kw| lower.contains(kw))
    }

    /// Extraire sources depuis sourcemap
    pub fn extract_sourcemap_sources(map_content: &str) -> Vec<String> {
        if let Ok(map) = serde_json::from_str::<serde_json::Value>(map_content) {
            if let Some(sources) = map.get("sources").and_then(|s| s.as_array()) {
                return sources
                    .iter()
                    .filter_map(|s| s.as_str().map(String::from))
                    .collect();
            }
        }
        Vec::new()
    }

    /// Décoder sourcemap inline base64
    pub fn decode_inline_sourcemap(data_url: &str) -> Option<String> {
        if let Some(base64_part) = data_url.strip_prefix("data:application/json;base64,") {
            base64::engine::general_purpose::STANDARD
                .decode(base64_part)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
        } else {
            None
        }
    }
}

/// Visiteur AST pour extraire toutes les URLs
struct UrlVisitor {
    urls: Vec<String>,
}

impl UrlVisitor {
    fn new() -> Self {
        Self { urls: Vec::new() }
    }

    fn visit_program(&mut self, program: &Program) {
        // Program est une struct, itérer sur program.body
        for stmt in &program.body {
            self.visit_statement(stmt);
        }
    }

    fn visit_statement(&mut self, stmt: &Statement) {
        match stmt {
            // Variants module directement
            Statement::ImportDeclaration(d) => {
                self.urls.push(d.source.value.to_string());
            }
            Statement::ExportNamedDeclaration(d) => {
                if let Some(src) = &d.source {
                    self.urls.push(src.value.to_string());
                }
            }
            Statement::ExportAllDeclaration(d) => {
                self.urls.push(d.source.value.to_string());
            }
            Statement::ExpressionStatement(expr_stmt) => {
                self.visit_expression(&expr_stmt.expression);
            }
            Statement::ReturnStatement(ret) => {
                if let Some(arg) = &ret.argument {
                    self.visit_expression(arg);
                }
            }
            Statement::VariableDeclaration(var_decl) => {
                for decl in &var_decl.declarations {
                    if let Some(init) = &decl.init {
                        self.visit_expression(init);
                    }
                }
            }
            Statement::IfStatement(if_stmt) => {
                self.visit_expression(&if_stmt.test);
                self.visit_statement(&if_stmt.consequent);
                if let Some(alt) = &if_stmt.alternate {
                    self.visit_statement(alt);
                }
            }
            Statement::ForStatement(for_stmt) => {
                if let Some(test) = &for_stmt.test {
                    self.visit_expression(test);
                }
                self.visit_statement(&for_stmt.body);
            }
            Statement::BlockStatement(block) => {
                for stmt in &block.body {
                    self.visit_statement(stmt);
                }
            }
            _ => {}
        }
    }

    fn visit_expression(&mut self, expr: &Expression) {
        match expr {
            Expression::StringLiteral(lit) => {
                self.urls.push(lit.value.to_string());
            }
            Expression::TemplateLiteral(tmpl) => {
                // Forme brute avec ${...}
                let mut raw = String::new();
                for (i, quasi) in tmpl.quasis.iter().enumerate() {
                    raw.push_str(&quasi.value.raw);
                    if i < tmpl.expressions.len() {
                        raw.push_str("${...}");
                    }
                }
                self.urls.push(raw.clone());

                // Formes développées : remplacer ${...} par 1, v1, api, users, config
                for replacement in &["1", "v1", "api", "users", "config"] {
                    let developed = raw.replace("${...}", replacement);
                    self.urls.push(developed);
                }
            }
            Expression::CallExpression(call) => {
                // atob("base64...") : obfuscation JS courante pour masquer une URL
                // en dur. On décode l'argument et on garde le résultat comme candidat,
                // en plus de visiter l'appel normalement (au cas où il n'est pas basé
                // sur de la vraie base64, le literal brut reste candidat aussi).
                if Self::is_atob_callee(&call.callee) {
                    if let Some(Expression::StringLiteral(lit)) =
                        call.arguments.first().and_then(|a| a.as_expression())
                    {
                        if let Some(decoded) = Self::decode_base64(&lit.value) {
                            self.urls.push(decoded);
                        }
                    }
                }

                // require("./module")
                // XMLHttpRequest.open("GET", "/api/endpoint")
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.visit_expression(e);
                    }
                }
                self.visit_expression(&call.callee);
            }
            Expression::NewExpression(new_expr) => {
                for arg in &new_expr.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.visit_expression(e);
                    }
                }
            }
            Expression::ArrayExpression(arr) => {
                for elem in &arr.elements {
                    if let Some(e) = elem.as_expression() {
                        self.visit_expression(e);
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop {
                        self.visit_expression(&p.value);
                    }
                }
            }
            Expression::AssignmentExpression(assign) => {
                self.visit_expression(&assign.right);
            }
            Expression::BinaryExpression(bin) => {
                self.visit_expression(&bin.left);
                self.visit_expression(&bin.right);
            }
            Expression::ConditionalExpression(cond) => {
                self.visit_expression(&cond.test);
                self.visit_expression(&cond.consequent);
                self.visit_expression(&cond.alternate);
            }
            Expression::ArrowFunctionExpression(arrow) => {
                if let Some(oxc_ast::ast::Statement::ExpressionStatement(expr_stmt)) =
                    arrow.body.statements.first()
                {
                    self.visit_expression(&expr_stmt.expression);
                }
            }
            _ => {
                // Essayer de visiter comme membre expression
                if let Some(member) = expr.as_member_expression() {
                    self.visit_member_expression(member);
                }
            }
        }
    }

    fn visit_member_expression(&mut self, member: &oxc_ast::ast::MemberExpression) {
        let mut segments = Vec::new();
        let mut current = Some(member);
        
        while let Some(mem) = current {
            if let Some(name) = mem.static_property_name() {
                segments.push(name.to_string());
            }
            
            current = match &mem.object() {
                expr => expr.as_member_expression(),
            };
        }
        
        segments.reverse();
        let joined = segments.join(".");
        
        if joined == "location.href"
            || joined == "location.assign"
            || joined == "location.replace"
            || joined == "window.location.href"
        {
            // la valeur est portée par l'AssignmentExpression parente, déjà visitée
        }
    }

    /// Vrai si `callee` est l'identifiant global `atob` (décodeur base64 du navigateur).
    fn is_atob_callee(callee: &Expression) -> bool {
        matches!(callee, Expression::Identifier(id) if id.name.as_str() == "atob")
    }

    /// Décode une chaîne base64 brute (pas de préfixe `data:...;base64,`, à la
    /// différence de `JsCrawler::decode_inline_sourcemap`). `None` si ce n'est pas du
    /// base64 valide ou que le résultat décodé n'est pas de l'UTF-8 valide.
    fn decode_base64(raw: &str) -> Option<String> {
        base64::engine::general_purpose::STANDARD
            .decode(raw)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_simple_url() {
        let code = r#"const url = "https://example.com/api/data";"#;
        let base = "https://test.com";
        
        let result = JsCrawler::extract_urls(code, base);
        assert!(result.is_ok());
        let urls = result.unwrap();
        assert!(urls.contains(&"https://example.com/api/data".to_string()));
    }

    #[test]
    fn test_extract_relative_url() {
        let code = r#"fetch("/api/users");"#;
        let base = "https://test.com";
        
        let result = JsCrawler::extract_urls(code, base);
        assert!(result.is_ok());
        let urls = result.unwrap();
        assert!(urls.contains(&"https://test.com/api/users".to_string()));
    }

    #[test]
    fn test_malformed_js() {
        // Le parsing AST échoue sur du JS incomplet, mais `extract_urls` ne doit
        // jamais le répercuter en erreur : elle bascule sur le fallback regex
        // ("Fallback regex si parse échoue") et retourne toujours `Ok`, avec ce
        // qu'elle a trouvé (ici rien). C'est le design voulu : un JS légèrement
        // cassé dans la nature ne doit pas faire sauter l'extraction entière pour
        // cette page (cette extraction est elle-même un best-effort de l'étage 3).
        let code = r#"const x = "#;
        let base = "https://test.com";

        let result = JsCrawler::extract_urls(code, base);
        assert!(result.is_ok());
    }

    #[test]
    fn test_base64_decode() {
        let code = r#"const data = atob("aHR0cHM6Ly9leGFtcGxlLmNvbS9zZWNyZXQ=");"#;
        let base = "https://test.com";
        
        let result = JsCrawler::extract_urls(code, base);
        assert!(result.is_ok());
        let urls = result.unwrap();
        assert!(urls.contains(&"https://example.com/secret".to_string()));
    }
}
