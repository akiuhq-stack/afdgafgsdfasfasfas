use std::{
    fs,
    io::ErrorKind,
    path::PathBuf,
    time::{Duration, Instant},
};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, KeyEventKind, Event, self};

use crate::{
    count::{CountJob, CountOutcome},
    scanner::{ScanJob, ScanOutcome},
};

// Import de utils pour fmt_duration (utilisé dans finish_scan)
use crate::utils::fmt_duration;

pub const MIN_W: u16 = 80;
pub const MIN_H: u16 = 24;
const TOAST_DURATION: Duration = Duration::from_millis(1800);
const SPLASH_AUTO_SECS: f32 = 1.5;

pub fn run_tui() -> anyhow::Result<()> {
    // Capturer l'ID du thread principal pour détecter panics hors-thread
    let main_thread_id = std::thread::current().id();
    
    // Setup panic hook pour gérer BoringSSL CBC et restaurer terminal si nécessaire
    let default_hook = std::panic::take_hook();
    
    let mut terminal = ratatui::init();
    
    // Hook unique après init : gère CBC + restore conditionnel
    std::panic::set_hook(Box::new(move |panic_info| {
        let payload = panic_info.payload();
        
        // Cas 1 : Panic BoringSSL CBC (worker thread) - pas de restore
        if let Some(s) = payload.downcast_ref::<&str>() {
            if s.contains("EVP_CIPHER_CTX_mode") || s.contains("CIPH_CBC_MODE") {
                // Pas de restore() - worker thread, TUI continue
                return;
            }
        } else if let Some(s) = payload.downcast_ref::<String>() {
            if s.contains("EVP_CIPHER_CTX_mode") || s.contains("CIPH_CBC_MODE") {
                return;
            }
        }
        
        // Cas 2 : Panic sur thread principal - restaurer terminal
        if std::thread::current().id() == main_thread_id {
            ratatui::restore();
        }
        
        // Afficher via hook d'origine
        default_hook(panic_info);
    }));
    
    let result = run_loop(&mut terminal);
    ratatui::restore();
    
    result
}

fn run_loop(terminal: &mut ratatui::DefaultTerminal) -> anyhow::Result<()> {
    let mut app = App::default();
    let tick = Duration::from_millis(200); // Réduit de 50ms à 200ms pour moins de CPU

    loop {
        terminal.draw(|f| crate::ui::draw(f, &app))?;

        if event::poll(tick)? {
            if let Event::Key(key) = event::read()? {
                app.on_key(key);
            }
        } else {
            app.tick();
        }

        if app.should_quit {
            return Ok(());
        }
    }
}

pub const MENU: [(&str, bool); 4] = [("START", true), ("TELEGRAM", true), ("FEATURES", true), ("QUIT", true)];

#[derive(PartialEq)]
pub enum Screen {
    Splash,
    Menu,
    Load,
    Counting,
    Scanning,
    ScanDone,
    TelegramInputToken,
    TelegramInputChatId,
    TelegramConfirm,
    Features,
    Error(String),
}

pub enum LoadCheck {
    Empty,
    Invalid(String),
    Valid { path: PathBuf, size: u64 },
}

pub struct ScanSummary {
    pub total: u64,
    pub success: u64,
    pub failed: u64,
    pub vulnerable: u64,
    pub credentials: u64,
    pub elapsed: Duration,
}

pub struct App {
    pub screen: Screen,
    screen_since: Instant,
    epoch: Instant,
    pub menu_index: usize,
    pub input: String,
    pub check: LoadCheck,
    pub toast: Option<(String, Instant)>,
    pub count_job: Option<CountJob>,
    pub scan_job: Option<ScanJob>,
    pub scan_summary: Option<ScanSummary>,
    // Config Telegram pour 2 bots (valid + invalid)
    pub telegram_valid_token: String,
    pub telegram_valid_chat_id: String,
    pub telegram_invalid_token: String,
    pub telegram_invalid_chat_id: String,
    pub telegram_input_mode: TelegramInputMode,
    pub telegram_input_step: TelegramInputStep,
    pub too_small: bool,
    pub should_quit: bool,
    pub recent_findings: std::collections::VecDeque<(String, String, String)>,
    pub output_dir: PathBuf,
}

pub enum TelegramInputMode {
    Valid,
    Invalid,
}

pub enum TelegramInputStep {
    Token,
    ChatId,
}

impl Default for App {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            screen: Screen::Splash,
            screen_since: now,
            epoch: now,
            menu_index: 0,
            input: String::new(),
            check: LoadCheck::Empty,
            toast: None,
            count_job: None,
            scan_job: None,
            scan_summary: None,
            telegram_valid_token: String::new(),
            telegram_valid_chat_id: String::new(),
            telegram_invalid_token: String::new(),
            telegram_invalid_chat_id: String::new(),
            telegram_input_mode: TelegramInputMode::Valid,
            telegram_input_step: TelegramInputStep::Token,
            too_small: false,
            should_quit: false,
            recent_findings: std::collections::VecDeque::with_capacity(8),
            output_dir: PathBuf::new(),
        }
    }
}

impl App {
    pub fn t(&self) -> f32 {
        self.epoch.elapsed().as_secs_f32()
    }

    pub fn age(&self) -> f32 {
        self.screen_since.elapsed().as_secs_f32()
    }



    fn goto(&mut self, screen: Screen) {
        self.screen = screen;
        self.screen_since = Instant::now();
    }

    fn show_toast(&mut self, text: String) {
        self.toast = Some((text, Instant::now()));
    }

    fn fail(&mut self, message: String) {
        self.count_job = None;
        self.scan_job = None;
        self.goto(Screen::Error(message));
    }

    fn quit(&mut self) {
        if let Some(job) = self.count_job.as_mut() {
            job.cancel();
        }
        if let Some(job) = self.scan_job.as_mut() {
            job.cancel();
        }
        self.should_quit = true;
    }

    pub fn tick(&mut self) {
        let expired = self
            .toast
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() > TOAST_DURATION);
        if expired {
            self.toast = None;
        }

        if matches!(self.screen, Screen::Splash) && self.age() >= SPLASH_AUTO_SECS {
            self.goto(Screen::Menu);
        }

        if matches!(self.screen, Screen::Counting) {
            if let Some(job) = self.count_job.as_mut() {
                job.sample();
                if let Some(result) = job.poll() {
                    self.finish_count(result);
                }
            }
        }

        if matches!(self.screen, Screen::Scanning) {
            if let Some(job) = self.scan_job.as_mut() {
                job.sample();

                // Alimente le panneau "Derniers findings". 
                // Note: Le panneau affiche TOUS les findings en temps réel (pas de filtre),
                // le mode de résolution ne s'applique pas au live feed.
                if let Some(state) = job.progress.state.get() {
                    for item in state.drain_recent_findings() {
                        self.recent_findings.push_back(item);
                        while self.recent_findings.len() > 8 {
                            self.recent_findings.pop_front();
                        }
                    }
                }

                if let Some(result) = job.poll() {
                    self.finish_scan(result);
                }
            }
        }
    }

    /// Comptage terminé → on enchaîne IMMÉDIATEMENT sur le scan, sans écran intermédiaire.
    fn finish_count(&mut self, result: anyhow::Result<CountOutcome>) {
        match result {
            Ok(CountOutcome::Done { lines, .. }) => {
                if let Some(job) = self.count_job.take() {
                    self.show_toast(format!("{lines} URL détectées"));
                    self.start_scan(job.path.clone(), job.size, lines);
                }
            }
            Ok(CountOutcome::Cancelled) => {
                self.count_job = None;
                self.show_toast("chargement annulé".to_string());
                self.goto(Screen::Load);
            }
            Err(e) => self.fail(format!("{e:#}")),
        }
    }

    fn finish_scan(&mut self, result: anyhow::Result<ScanOutcome>) {
        match result {
            Ok(ScanOutcome::Done { elapsed, vulnerable }) => {
                if let Some(job) = self.scan_job.take() {
                    let s = job.stats;
                    self.scan_summary = Some(ScanSummary {
                        total: s.processed,
                        success: s.success,
                        failed: s.failed,
                        vulnerable: s.vulnerable,
                        credentials: s.credentials,
                        elapsed,
                    });

                    // Envoie une notification de fin de scan aux 2 bots Telegram
                    if let Some(config) = crate::telegram::TelegramConfig::load() {
                        let bot_valid = crate::telegram_send::TelegramBot::new(
                            config.valid_token.clone(),
                            config.valid_chat_id.clone(),
                        );
                        let bot_invalid = crate::telegram_send::TelegramBot::new(
                            config.invalid_token,
                            config.invalid_chat_id,
                        );
                        let elapsed_str = fmt_duration(elapsed);
                        bot_valid.send_summary(s.processed, vulnerable, s.credentials, &elapsed_str);
                        bot_invalid.send_summary(s.processed, vulnerable, s.credentials, &elapsed_str);
                    }
                }
                self.goto(Screen::ScanDone);
            }
            Ok(ScanOutcome::Cancelled) => {
                self.scan_job = None;
                self.show_toast("scan annulé".to_string());
                self.goto(Screen::Menu);
            }
            Err(e) => self.fail(format!("{e:#}")),
        }
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        // Ignorer tous les événements sauf Press pour éviter les doublons
        if key.kind != KeyEventKind::Press {
            return;
        }
        
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == KeyCode::Char('c') {
            self.quit();
            return;
        }
        if self.too_small {
            if key.code == KeyCode::Char('q') {
                self.quit();
            }
            return;
        }
        match self.screen {
            Screen::Splash => self.goto(Screen::Menu),
            Screen::Menu => self.key_menu(key.code),
            Screen::Load => self.key_load(key),
            Screen::Counting => {
                if key.code == KeyCode::Esc {
                    if let Some(job) = self.count_job.as_mut() {
                        job.cancel();
                    }
                }
            }
            Screen::Scanning => {
                if key.code == KeyCode::Esc {
                    if let Some(job) = self.scan_job.as_mut() {
                        job.cancel();
                    }
                }
            }
            Screen::ScanDone | Screen::Error(_) | Screen::Features => match key.code {
                KeyCode::Enter | KeyCode::Esc => self.goto(Screen::Menu),
                KeyCode::Char('q') => self.quit(),
                _ => {}
            },
            Screen::TelegramInputToken | Screen::TelegramInputChatId | Screen::TelegramConfirm => {
                self.key_telegram_input(key);
            }
        }
    }

    fn key_menu(&mut self, code: KeyCode) {
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.menu_step(-1),
            KeyCode::Down | KeyCode::Char('j') => self.menu_step(1),
            KeyCode::Char('q') => self.quit(),
            KeyCode::Enter => match self.menu_index {
                0 => self.goto(Screen::Load),
                1 => self.goto(Screen::TelegramInputToken),
                2 => self.goto(Screen::Features), // Features (index 2)
                3 => self.quit(), // Quit (index 3)
                _ => {}
            },
            _ => {}
        }
    }

    fn menu_step(&mut self, dir: isize) {
        let n = MENU.len() as isize;
        let mut i = self.menu_index as isize;
        for _ in 0..n {
            i = (i + dir).rem_euclid(n);
            if MENU.get(i as usize).is_some_and(|m| m.1) {
                self.menu_index = i as usize;
                return;
            }
        }
    }

    fn key_load(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => self.goto(Screen::Menu),
            KeyCode::Enter => self.submit(),
            KeyCode::Backspace => {
                self.input.pop();
                self.revalidate();
            }
            KeyCode::Char('u') if ctrl => {
                self.input.clear();
                self.revalidate();
            }
            KeyCode::Char(c) if !ctrl => {
                self.input.push(c);
                self.revalidate();
            }
            _ => {}
        }
    }

    fn key_telegram_input(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc => self.goto(Screen::Menu),
            KeyCode::Enter => {
                match self.screen {
                    Screen::TelegramInputToken => {
                        if !self.input.is_empty() {
                            // Stocker le token selon le mode actuel (Valid ou Invalid)
                            match self.telegram_input_mode {
                                TelegramInputMode::Valid => {
                                    self.telegram_valid_token = self.input.clone();
                                }
                                TelegramInputMode::Invalid => {
                                    self.telegram_invalid_token = self.input.clone();
                                }
                            }
                            self.input.clear();
                            self.telegram_input_step = TelegramInputStep::ChatId;
                            self.screen = Screen::TelegramInputChatId;
                            let mode_name = match self.telegram_input_mode {
                                TelegramInputMode::Valid => "VALID",
                                TelegramInputMode::Invalid => "INVALID",
                            };
                            self.show_toast(format!("Token {} enregistré", mode_name));
                        } else {
                            self.show_toast("Veuillez entrer le token".to_string());
                        }
                    }
                    Screen::TelegramInputChatId => {
                        if !self.input.is_empty() {
                            // Stocker le chat_id selon le mode actuel
                            match self.telegram_input_mode {
                                TelegramInputMode::Valid => {
                                    self.telegram_valid_chat_id = self.input.clone();
                                }
                                TelegramInputMode::Invalid => {
                                    self.telegram_invalid_chat_id = self.input.clone();
                                }
                            }
                            self.input.clear();
                            
                            // Si on vient de terminer Valid, passer à Invalid
                            if matches!(self.telegram_input_mode, TelegramInputMode::Valid) {
                                self.telegram_input_mode = TelegramInputMode::Invalid;
                                self.telegram_input_step = TelegramInputStep::Token;
                                self.screen = Screen::TelegramInputToken;
                                self.show_toast("Chat ID VALID enregistré → Config INVALID".to_string());
                            } else {
                                // Terminé, aller à la confirmation
                                self.screen = Screen::TelegramConfirm;
                                self.show_toast("Chat ID INVALID enregistré".to_string());
                            }
                        } else {
                            self.show_toast("Veuillez entrer le chat ID".to_string());
                        }
                    }
                    Screen::TelegramConfirm => {
                        self.submit_telegram();
                    }
                    _ => {}
                }
            }
            KeyCode::Backspace => {
                if !self.input.is_empty() {
                    self.input.pop();
                }
            }
            KeyCode::Char('u') if ctrl => {
                self.input.clear();
            }
            KeyCode::Char(c) if !ctrl => {
                self.input.push(c);
            }
            _ => {}
        }
    }

    fn revalidate(&mut self) {
        self.check = validate(&self.input);
    }

    fn submit(&mut self) {
        match &self.check {
            LoadCheck::Valid { path, size } => {
                let (path, size) = (path.clone(), *size);
                self.start_counting(path, size);
            }
            _ => {
                if matches!(self.check, LoadCheck::Empty) {
                    self.check = LoadCheck::Invalid("saisissez ou collez un chemin".to_string());
                }
            }
        }
    }

    fn start_counting(&mut self, path: PathBuf, size: u64) {
        match CountJob::spawn(path, size) {
            Ok(job) => {
                self.count_job = Some(job);
                self.goto(Screen::Counting);
            }
            Err(e) => self.fail(format!("{e:#}")),
        }
    }

    /// Démarre le scan directement, sans action utilisateur.
    fn start_scan(&mut self, path: PathBuf, size: u64, total_urls: u64) {
        // Préparer output_dir
        let epoch_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.output_dir = std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join("run")
            .join(epoch_secs.to_string());
        
        match ScanJob::spawn(path, size, total_urls) {
            Ok(job) => {
                self.scan_job = Some(job);
                self.goto(Screen::Scanning);
            }
            Err(e) => self.fail(format!("{e:#}")),
        }
    }

    fn submit_telegram(&mut self) {
        // Vérifier que les 4 champs sont remplis
        if self.telegram_valid_token.is_empty() || self.telegram_valid_chat_id.is_empty()
            || self.telegram_invalid_token.is_empty() || self.telegram_invalid_chat_id.is_empty()
        {
            self.show_toast("Tous les champs doivent être remplis".to_string());
            return;
        }

        let config = crate::telegram::TelegramConfig {
            valid_token: self.telegram_valid_token.clone(),
            valid_chat_id: self.telegram_valid_chat_id.clone(),
            invalid_token: self.telegram_invalid_token.clone(),
            invalid_chat_id: self.telegram_invalid_chat_id.clone(),
        };
        
        match config.save() {
            Ok(()) => {
                // Tester les 2 bots
                let bot_valid = crate::telegram_send::TelegramBot::new(
                    config.valid_token.clone(),
                    config.valid_chat_id.clone(),
                );
                let bot_invalid = crate::telegram_send::TelegramBot::new(
                    config.invalid_token.clone(),
                    config.invalid_chat_id.clone(),
                );

                let valid_ok = bot_valid.test_connection().unwrap_or(false);
                let invalid_ok = bot_invalid.test_connection().unwrap_or(false);

                if valid_ok && invalid_ok {
                    // Envoyer les messages de test aux 2 bots
                    let _ = bot_valid.send_message("🟢 Bot VALID configuré");
                    let _ = bot_invalid.send_message("🔴 Bot INVALID configuré");
                    self.show_toast("Config Telegram sauvegardée ✓ Messages envoyés !".to_string());
                } else if !valid_ok {
                    self.show_toast("Erreur: test bot VALID échoué".to_string());
                } else {
                    self.show_toast("Erreur: test bot INVALID échoué".to_string());
                }
                
                self.goto(Screen::Menu);
            }
            Err(e) => self.fail(format!("Erreur sauvegarde: {e:#}")),
        }
    }
}

fn validate(input: &str) -> LoadCheck {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return LoadCheck::Empty;
    }
    if !trimmed.to_lowercase().ends_with(".txt") {
        return LoadCheck::Invalid("extension .txt requise".to_string());
    }
    let meta = match fs::metadata(trimmed) {
        Ok(m) => m,
        Err(e) => {
            return LoadCheck::Invalid(match e.kind() {
                ErrorKind::NotFound => "fichier introuvable".to_string(),
                ErrorKind::PermissionDenied => "permission refusée".to_string(),
                _ => format!("accès impossible : {e}"),
            })
        }
    };
    if !meta.is_file() {
        return LoadCheck::Invalid("ce n'est pas un fichier".to_string());
    }
    if fs::File::open(trimmed).is_err() {
        return LoadCheck::Invalid("fichier illisible".to_string());
    }
    LoadCheck::Valid { path: PathBuf::from(trimmed), size: meta.len() }
}