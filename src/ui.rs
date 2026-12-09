//! Module de rendu TUI avec ratatui

use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Block, Borders, Gauge, List, ListItem, Paragraph, Wrap},
    Frame,
};

use crate::app::{App, LoadCheck, Screen, MIN_H, MIN_W, MENU};
use crate::banner;
use crate::theme::{self, fg};

/// Récupère un `Rect` d'un découpage `Layout::split` sans paniquer. Le nombre
/// d'accès correspond toujours au nombre de contraintes passées à `split` dans la
/// même fonction, donc l'index est en pratique toujours valide — mais `chunks[i]`
/// reste une indexation brute (clippy::indexing_slicing, deny). Un index hors bornes
/// (qui ne devrait jamais arriver) retourne un `Rect` vide plutôt que de paniquer.
fn chunk(areas: &[Rect], index: usize) -> Rect {
    areas.get(index).copied().unwrap_or_default()
}

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();

    // Vérifier taille minimale
    if area.width < MIN_W || area.height < MIN_H {
        draw_too_small(frame, area);
        return;
    }

    // Cadre principal
    let main_block = Block::default()
        .borders(Borders::ALL)
        .title(Line::from(vec![
            Span::styled(" MORITZ ", fg(theme::ACCENT)),
        ]))
        .title_bottom(Line::from(vec![
            Span::styled(format!(" {:.1}s ", app.t()), fg(theme::TEXT)),
        ]).alignment(Alignment::Right));

    let inner = main_block.inner(area);
    frame.render_widget(main_block, area);

    // Dispatcher selon écran
    match &app.screen {
        Screen::Splash => draw_splash(frame, inner, app),
        Screen::Menu => draw_menu(frame, inner, app),
        Screen::Load => draw_load(frame, inner, app),
        Screen::Counting => draw_counting(frame, inner, app),
        Screen::Scanning => draw_scanning(frame, inner, app),
        Screen::ScanDone => draw_scan_done(frame, inner, app),
        Screen::Error(msg) => draw_error(frame, inner, msg),
        Screen::TelegramInputToken => draw_telegram_input(frame, inner, app, true),
        Screen::TelegramInputChatId => draw_telegram_input(frame, inner, app, false),
        Screen::TelegramConfirm => draw_telegram_confirm(frame, inner, app),
        Screen::Features => draw_features(frame, inner, app),
    }

    // Toast en bas
    if let Some((text, _)) = &app.toast {
        draw_toast(frame, area, text);
    }
}

fn draw_too_small(frame: &mut Frame, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .style(Style::default().bg(theme::col(theme::BG)).fg(theme::col(theme::TEXT)));

    let msg = Paragraph::new(format!(
        "Terminal trop petit\n\nMinimum: {MIN_W}x{MIN_H}\nActuel: {}x{}",
        area.width, area.height
    ))
    .alignment(Alignment::Center)
    .block(block);

    frame.render_widget(msg, area);
}

fn draw_splash(frame: &mut Frame, area: Rect, app: &App) {
    let alpha = (app.age() / 1.5).min(1.0);
    let lines = banner::banner_lines(&banner::art(), app.t(), alpha);
    let line_count = lines.len() as u16;

    let text = Text::from(lines);
    let para = Paragraph::new(text)
        .alignment(Alignment::Center)
        .style(theme::fg(theme::ACCENT));

    let centered = center_rect(area, 60, line_count + 2);
    frame.render_widget(para, centered);
}

fn draw_menu(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(8),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .split(area);

    // Banner
    let banner_lines = banner::small_banner(app.t());
    let banner_text = Text::from(banner_lines);
    let banner_widget = Paragraph::new(banner_text)
        .alignment(Alignment::Center)
        .style(fg(theme::ACCENT));
    frame.render_widget(banner_widget, chunk(&chunks, 0));

    // Menu items
    let items: Vec<ListItem> = MENU
        .iter()
        .enumerate()
        .map(|(i, (label, enabled))| {
            let style = if i == app.menu_index {
                Style::default().fg(theme::col(theme::ACCENT)).add_modifier(Modifier::BOLD)
            } else if *enabled {
                fg(theme::TEXT)
            } else {
                fg(theme::TEXT).add_modifier(Modifier::DIM)
            };

            let prefix = if i == app.menu_index { "▶ " } else { "  " };
            ListItem::new(format!("{prefix}{label}")).style(style)
        })
        .collect();

    let list = List::new(items)
        .style(fg(theme::TEXT));

    let menu_area = center_rect(chunk(&chunks, 1), 30, MENU.len() as u16);
    frame.render_widget(list, menu_area);

    // Footer
    let footer = Paragraph::new("↑/↓ naviguer  Enter sélectionner  q quitter")
        .alignment(Alignment::Center)
        .style(fg(theme::LILAC).add_modifier(Modifier::DIM));
    frame.render_widget(footer, chunk(&chunks, 2));
}

fn draw_load(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(30),
            Constraint::Length(5),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .split(area);

    // Titre
    let title = Paragraph::new("Charger une liste d'URLs")
        .alignment(Alignment::Center)
        .style(fg(theme::ACCENT).add_modifier(Modifier::BOLD));
    frame.render_widget(title, chunk(&chunks, 0));

    // Champ de saisie
    let cursor_visible = (app.t() % 1.0) < 0.5;
    let cursor = if cursor_visible { "█" } else { " " };
    let input_text = format!("{}{cursor}", app.input);

    let input = Paragraph::new(input_text)
        .style(fg(theme::TEXT))
        .block(Block::default().borders(Borders::ALL).title(" Chemin du fichier .txt "));

    let input_area = center_rect(chunk(&chunks, 1), 70, 3);
    frame.render_widget(input, input_area);

    // Status
    let (status_text, status_style) = match &app.check {
        LoadCheck::Empty => ("Saisissez le chemin d'un fichier .txt".to_string(), fg(theme::LILAC).add_modifier(Modifier::DIM)),
        LoadCheck::Invalid(msg) => (format!("✗ {msg}"), Style::default().fg(ratatui::style::Color::Red)),
        LoadCheck::Valid { size, .. } => {
            let size_mb = (*size as f64) / 1_024_000.0;
            (format!("✓ Fichier valide ({size_mb:.2} MB)"), Style::default().fg(ratatui::style::Color::Green))
        }
    };

    let status = Paragraph::new(status_text)
        .alignment(Alignment::Center)
        .style(status_style);
    frame.render_widget(status, chunk(&chunks, 2));

    // Footer
    let footer = Paragraph::new("Enter valider  Échap revenir")
        .alignment(Alignment::Center)
        .style(fg(theme::LILAC).add_modifier(Modifier::DIM));
    frame.render_widget(footer, chunk(&chunks, 3));
}

fn draw_counting(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(30),
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .split(area);

    // Titre
    let title = Paragraph::new("Comptage des URLs...")
        .alignment(Alignment::Center)
        .style(fg(theme::ACCENT).add_modifier(Modifier::BOLD));
    frame.render_widget(title, chunk(&chunks, 0));

    // Barre indéterminée
    let progress = ((app.t() * 20.0) % 100.0) as u16;
    let gauge = Gauge::default()
        .block(Block::default().borders(Borders::ALL))
        .gauge_style(fg(theme::ACCENT))
        .ratio(f64::from(progress) / 100.0);
    frame.render_widget(gauge, chunk(&chunks, 1));

    // Compteur
    if let Some(job) = &app.count_job {
        let count_text = format!("{} lignes détectées", job.stats.lines);
        let count = Paragraph::new(count_text)
            .alignment(Alignment::Center)
            .style(theme::fg(theme::TEXT));
        frame.render_widget(count, chunk(&chunks, 2));
    }

    // Footer
    let footer = Paragraph::new("Échap annuler")
        .alignment(Alignment::Center)
        .style(fg(theme::LILAC).add_modifier(Modifier::DIM));
    frame.render_widget(footer, chunk(&chunks, 3));
}

fn draw_scanning(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),  // Block pour stats principales
            Constraint::Length(5),  // Block pour metrics techniques
            Constraint::Length(4),  // Gauge de progression
            Constraint::Min(1),     // Findings
            Constraint::Length(1),  // Footer
        ])
        .split(area);

    // Stats supérieures dans un block
    if let Some(job) = &app.scan_job {
        let stats = job.stats;

        // Block 1 : Compteurs principaux
        let stats_text = format!(
            "URLs: {}/{}   Vulnérables: {}   Credentials: {}   Timeouts: {}\n\
             {:.1} req/s   {:.1} vérifiés/s   Échecs: {}",
            stats.requests, job.total_urls, stats.vulnerable, stats.credentials, stats.timeouts,
            stats.requests_per_s, stats.processed_per_s, stats.failed
        );
        let stats_block = Paragraph::new(stats_text)
            .alignment(Alignment::Center)
            .style(fg(theme::TEXT))
            .block(Block::default().borders(Borders::ALL).title(" Statistiques "));
        frame.render_widget(stats_block, chunk(&chunks, 0));

        // Block 2 : Autoscaler metrics
        let autoscale_text = format!(
            "Concurrency: {}   In-flight: {}\n\
             Timeout rate: {:.1}%   P95: {}ms",
            stats.concurrency_limit, stats.in_flight, stats.timeout_rate, stats.p95_ms
        );
        let autoscale_block = Paragraph::new(autoscale_text)
            .alignment(Alignment::Center)
            .style(fg(theme::ACCENT))
            .block(Block::default().borders(Borders::ALL).title(" Performance "));
        frame.render_widget(autoscale_block, chunk(&chunks, 1));

        // Gauge de progression
        let gauge = Gauge::default()
            .block(Block::default().borders(Borders::ALL).title(format!(" Progression {:.1}% ", stats.pct)))
            .gauge_style(fg(theme::ACCENT))
            .ratio(stats.pct / 100.0);
        frame.render_widget(gauge, chunk(&chunks, 2));
    }

    // Findings récents
    if !app.recent_findings.is_empty() {
        let items: Vec<ListItem> = app.recent_findings
            .iter()
            .rev()
            .map(|(host, family, masked)| {
                let line = format!("{host} │ {family} │ {masked}");
                ListItem::new(line).style(fg(theme::TEXT).add_modifier(Modifier::DIM))
            })
            .collect();

        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title(" Derniers findings "));
        frame.render_widget(list, chunk(&chunks, 3));
    }

    // Footer
    let footer = Paragraph::new("Échap arrêter")
        .alignment(Alignment::Center)
        .style(fg(theme::LILAC).add_modifier(Modifier::DIM));
    frame.render_widget(footer, chunk(&chunks, 4));
}

fn draw_scan_done(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(20),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .split(area);

    // Titre
    let title = Paragraph::new("Scan terminé")
        .alignment(Alignment::Center)
        .style(fg(theme::ACCENT).add_modifier(Modifier::BOLD));
    frame.render_widget(title, chunk(&chunks, 0));

    // Résumé. Libellés alignés sur la vraie sémantique des compteurs (§6-E point 16) :
    // `vulnerable` compte des *hôtes*, `credentials` compte des *secrets* — avant ce
    // correctif la ligne affichait "Secrets: {vulnerable}", un compte d'hôtes présenté
    // comme un compte de secrets.
    if let Some(summary) = &app.scan_summary {
        let summary_text = format!(
            "Total: {}\nSuccès: {}\nÉchecs: {}\nHôtes vulnérables: {}\nCredentials: {}\nDurée: {}\n\nRésultats: {}",
            summary.total,
            summary.success,
            summary.failed,
            summary.vulnerable,
            summary.credentials,
            crate::utils::fmt_duration(summary.elapsed),
            app.output_dir.display()
        );

        let summary_para = Paragraph::new(summary_text)
            .alignment(Alignment::Center)
            .style(fg(theme::TEXT))
            .wrap(Wrap { trim: true });

        frame.render_widget(summary_para, chunk(&chunks, 1));
    }

    // Footer
    let footer = Paragraph::new("Enter revenir au menu")
        .alignment(Alignment::Center)
        .style(fg(theme::LILAC).add_modifier(Modifier::DIM));
    frame.render_widget(footer, chunk(&chunks, 2));
}

fn draw_error(frame: &mut Frame, area: Rect, msg: &str) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Erreur ")
        .style(Style::default().bg(ratatui::style::Color::DarkGray).fg(ratatui::style::Color::Red));

    let para = Paragraph::new(msg)
        .alignment(Alignment::Center)
        .block(block)
        .wrap(Wrap { trim: true });

    let error_area = center_rect(area, 60, 10);
    frame.render_widget(para, error_area);

    let footer_area = Rect {
        y: error_area.y + error_area.height,
        height: 1,
        ..error_area
    };
    let footer = Paragraph::new("Enter revenir")
        .alignment(Alignment::Center)
        .style(fg(theme::LILAC).add_modifier(Modifier::DIM));
    frame.render_widget(footer, footer_area);
}

fn draw_telegram_input(frame: &mut Frame, area: Rect, app: &App, is_token: bool) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(20),
            Constraint::Length(5),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .split(area);

    // Titre indiquant le mode actuel (VALID ou INVALID)
    let mode_name = match app.telegram_input_mode {
        crate::app::TelegramInputMode::Valid => "🟢 VALID",
        crate::app::TelegramInputMode::Invalid => "🔴 INVALID",
    };
    
    let step_name = if is_token { "Token" } else { "Chat ID" };
    let title_text = format!("Config Telegram {} - {}", mode_name, step_name);

    let title = Paragraph::new(title_text)
        .alignment(Alignment::Center)
        .style(fg(theme::ACCENT).add_modifier(Modifier::BOLD));
    frame.render_widget(title, chunk(&chunks, 0));

    // Champ de saisie
    let cursor_visible = (app.t() % 1.0) < 0.5;
    let cursor = if cursor_visible { "█" } else { " " };

    let display_text = if is_token && app.input.len() > 12 {
        let head = app.input.get(..12).unwrap_or(&app.input);
        format!("{head}...{cursor}")
    } else {
        format!("{}{cursor}", app.input)
    };

    let input = Paragraph::new(display_text)
        .style(fg(theme::TEXT))
        .block(Block::default().borders(Borders::ALL).title(if is_token { " Token " } else { " Chat ID " }));

    let input_area = center_rect(chunk(&chunks, 1), 70, 3);
    frame.render_widget(input, input_area);

    // Info sur la progression
    let info_text = match app.telegram_input_mode {
        crate::app::TelegramInputMode::Valid => {
            "Bot VALID : recevra uniquement les credentials VALIDES"
        }
        crate::app::TelegramInputMode::Invalid => {
            "Bot INVALID : recevra uniquement les credentials INVALIDES/ERREURS"
        }
    };

    let info = Paragraph::new(info_text)
        .alignment(Alignment::Center)
        .style(fg(theme::LILAC));
    frame.render_widget(info, chunk(&chunks, 2));

    // Footer
    let footer = Paragraph::new("Enter continuer  Échap annuler")
        .alignment(Alignment::Center)
        .style(fg(theme::LILAC).add_modifier(Modifier::DIM));
    frame.render_widget(footer, chunk(&chunks, 3));
}

fn draw_telegram_confirm(frame: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(20),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .split(area);

    let title = Paragraph::new("Confirmer la configuration Telegram")
        .alignment(Alignment::Center)
        .style(fg(theme::ACCENT).add_modifier(Modifier::BOLD));
    frame.render_widget(title, chunk(&chunks, 0));

    // Récap des 2 bots
    let valid_token_display = if app.telegram_valid_token.len() > 12 {
        let head = app.telegram_valid_token.get(..12).unwrap_or(&app.telegram_valid_token);
        format!("{head}...")
    } else {
        app.telegram_valid_token.clone()
    };
    
    let invalid_token_display = if app.telegram_invalid_token.len() > 12 {
        let head = app.telegram_invalid_token.get(..12).unwrap_or(&app.telegram_invalid_token);
        format!("{head}...")
    } else {
        app.telegram_invalid_token.clone()
    };

    let recap_text = format!(
        "🟢 Bot VALID (credentials valides uniquement)\n\
         Token: {}\n\
         Chat ID: {}\n\
         \n\
         🔴 Bot INVALID (credentials invalides/erreurs)\n\
         Token: {}\n\
         Chat ID: {}\n\
         \n\
         Enter pour enregistrer et tester les 2 bots",
        valid_token_display,
        app.telegram_valid_chat_id,
        invalid_token_display,
        app.telegram_invalid_chat_id
    );

    let recap = Paragraph::new(recap_text)
        .alignment(Alignment::Center)
        .style(fg(theme::TEXT));
    frame.render_widget(recap, chunk(&chunks, 1));

    // Footer
    let footer = Paragraph::new("Enter enregistrer  Échap annuler")
        .alignment(Alignment::Center)
        .style(fg(theme::LILAC).add_modifier(Modifier::DIM));
    frame.render_widget(footer, chunk(&chunks, 2));
}

fn draw_toast(frame: &mut Frame, area: Rect, text: &str) {
    let toast_area = Rect {
        x: area.x + 2,
        y: area.y + area.height.saturating_sub(3),
        width: area.width.saturating_sub(4),
        height: 1,
    };

    let toast = Paragraph::new(text)
        .style(fg(theme::ACCENT).add_modifier(Modifier::BOLD))
        .alignment(Alignment::Center);

    frame.render_widget(toast, toast_area);
}

fn draw_features(frame: &mut Frame, area: Rect, _app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .split(area);

    // Titre
    let title = Paragraph::new("MODULES D'EXPLOITATION ACTIFS")
        .alignment(Alignment::Center)
        .style(fg(theme::ACCENT).add_modifier(Modifier::BOLD));
    frame.render_widget(title, chunk(&chunks, 0));

    // Liste simple et clean
    let features_text = vec![
        "",
        "",
        "📂 PATHs TRAVERSAL",
        "",
        "",
        "🔄 React2Shell | Php2Shell",
        "",
        "",
        "🔍 JS INLINE SCAN",
        "",
        "",
        "🔒 XSS | BackUP",
        "",
        "",
        "📂 SSRF | LFI",
        "",
        "",
        "🔎 GitDump",
        "",
        "",
        "🦋 IGNITION",
        "",
        "",
    ];

    let features_list: Vec<ListItem> = features_text
        .iter()
        .map(|line| {
            let style = if line.starts_with("📂") || line.starts_with("🔄") || 
                         line.starts_with("🔍") || line.starts_with("🔒") || 
                         line.starts_with("🔎") || line.starts_with("🦋") {
                fg(theme::ACCENT).add_modifier(Modifier::BOLD)
            } else {
                fg(theme::TEXT)
            };
            ListItem::new(*line).style(style)
        })
        .collect();

    let list = List::new(features_list)
        .block(Block::default());
    frame.render_widget(list, chunk(&chunks, 1));

    // Footer
    let footer = Paragraph::new("Enter ou Échap pour retourner au menu  │  Q pour quitter")
        .alignment(Alignment::Center)
        .style(fg(theme::LILAC).add_modifier(Modifier::DIM));
    frame.render_widget(footer, chunk(&chunks, 2));
}

fn center_rect(area: Rect, width_percent: u16, height: u16) -> Rect {
    let width = (area.width * width_percent) / 100;
    let height = height.min(area.height);

    Rect {
        x: area.x + (area.width.saturating_sub(width)) / 2,
        y: area.y + (area.height.saturating_sub(height)) / 2,
        width,
        height,
    }
}
