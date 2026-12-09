#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::todo,
    clippy::unimplemented,
    clippy::dbg_macro
)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![warn(clippy::pedantic)]
// `clippy::pedantic` est volontairement bruyant. Les lints ci-dessous sont des choix
// de style qui ne changent aucun comportement observable (détail et raisonnement par
// lint dans AUDIT.md) : les "corriger" demanderait de réécrire des centaines de sites
// d'appel sans aucun gain fonctionnel, pour un risque de régression mécanique largement
// supérieur au bénéfice. Les lints qui peuvent réellement causer un panic en production
// (unwrap_used, expect_used, indexing_slicing, panic, todo, unimplemented, dbg_macro)
// restent `deny` ci-dessus et sont, eux, corrigés à la source partout où ils apparaissaient.
#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::module_name_repetitions,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::uninlined_format_args,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::format_push_string,
    clippy::doc_markdown,
    clippy::needless_pass_by_value,
    clippy::items_after_statements,
    clippy::unnecessary_wraps,
    clippy::redundant_closure_for_method_calls,
    clippy::map_unwrap_or,
    clippy::unused_self,
    clippy::needless_borrows_for_generic_args,
    clippy::default_trait_access,
    clippy::if_not_else,
    clippy::ignored_unit_patterns,
    clippy::ref_option,
    clippy::wildcard_imports,
    clippy::needless_raw_string_hashes,
    clippy::needless_continue,
    clippy::unused_async,
    clippy::implicit_clone,
    clippy::match_single_binding,
    clippy::single_match_else
)]

mod adapt;
mod app;
mod autoscale;
mod backups;
mod banner;
mod body_limits;
mod concurrency;
mod config;
mod count;
mod crawler_js;
mod dedup;
mod errors;
mod fetch;
mod gitdump;
mod headers_inject;
mod ignition;
mod journal;
mod joomla;
mod lfi;
mod logger;
mod mailmeta;
mod normalize;
mod netprobe;
mod paths;
mod pipeline;
mod probe;
mod provider_extractor;
mod quota;
mod ratelimit;
mod report;
mod resolver;
mod retry_after;
mod scanner;
mod score;
mod secrets;
mod secrets_patterns;
mod sender;
mod shells;
mod ssrf;
mod state;
mod telegram;
mod telegram_send;
mod theme;
mod types;
mod ui;
mod utils;
mod validate;
mod validate_live;
mod waf;
mod webshell_exploit;

use anyhow::Result;

fn main() -> Result<()> {
    // Catch panic BoringSSL (cipher incompatibles)
    std::panic::set_hook(Box::new(|panic_info| {
        let payload = panic_info.payload();
        
        // Vérifier si c'est l'erreur BoringSSL CBC
        if let Some(s) = payload.downcast_ref::<&str>() {
            if s.contains("EVP_CIPHER_CTX_mode") || s.contains("CIPH_CBC_MODE") {
                eprintln!("⚠️  Warning: Site incompatible (TLS cipher CBC) - Skipped");
                return; // Ignorer silencieusement
            }
        } else if let Some(s) = payload.downcast_ref::<String>() {
            if s.contains("EVP_CIPHER_CTX_mode") || s.contains("CIPH_CBC_MODE") {
                eprintln!("⚠️  Warning: Site incompatible (TLS cipher CBC) - Skipped");
                return;
            }
        }
        
        // Autres panics : afficher normalement
        eprintln!("\n================================================================================");
        eprintln!("PANIC: {:?}", panic_info);
        eprintln!("================================================================================");
    }));
    
    let args: Vec<String> = std::env::args().collect();

    if args.get(1).is_some_and(|a| a == "--version" || a == "-V") {
        println!("leakd {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    
    let result = app::run_tui();
    
    // Si erreur ou panic, garder la console ouverte sur Windows
    if result.is_err() {
        #[cfg(target_os = "windows")]
        {
            eprintln!("\n================================================================================");
            eprintln!("Le programme s'est arrêté avec une erreur.");
            eprintln!("================================================================================");
            eprintln!("\nAppuyez sur Entrée pour fermer cette fenêtre...");
            let mut input = String::new();
            let _ = std::io::stdin().read_line(&mut input);
        }
    }
    
    result
}
