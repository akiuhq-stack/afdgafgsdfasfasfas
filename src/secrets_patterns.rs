//! Secret patterns table — données pures, source unique des motifs

#![allow(dead_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum Strength {
    Generic,
    Specific,
}

pub struct KeyedSpec {
    pub family: &'static str,
    pub specific_keys: &'static [&'static str],
    pub generic_keys: &'static [&'static str],
    pub value_pattern: &'static str,
    pub base_score: u8,
}

pub struct BareSpec {
    pub family: &'static str,
    pub pattern: &'static str,
    pub base_score: u8,
    pub strength: Strength,
}

/// Specification d'un provider mail avec toutes ses variations
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct ProviderSpec {
    pub id: &'static str,
    pub driver_aliases: &'static [&'static str],
    pub key_names: &'static [&'static str],
    pub value_pattern: &'static str,
    pub require_pair: Option<(&'static [&'static str], &'static str)>, // (key_names, pattern)
    pub smtp_hosts: &'static [&'static str],
    pub base_score: u8,
}

// ═══════════════════════════════════════════════════════════════════════════
// TABLE DES PROVIDERS MAIL
// ═══════════════════════════════════════════════════════════════════════════

#[allow(dead_code)]
pub const PROVIDERS: &[ProviderSpec] = &[
    ProviderSpec {
        id: "MAILGUN",
        driver_aliases: &["mailgun"],
        key_names: &[
            "MAILGUN_SECRET", "MAILGUN_API_KEY", "MAILGUN_APIKEY", 
            "MAILGUN_PRIVATE_API_KEY", "MAILGUN_SIGNING_KEY",
            "mailgun_secret", "mailgun_api_key", "mailgun_apikey",
        ],
        value_pattern: r"key-[a-f0-9]{32}",
        require_pair: None,
        smtp_hosts: &["smtp.mailgun.org", "smtp.eu.mailgun.org"],
        base_score: 90,
    },
    ProviderSpec {
        id: "SENDGRID",
        driver_aliases: &["sendgrid", "sg"],
        key_names: &[
            "SENDGRID_API_KEY", "SENDGRID_KEY", "SENDGRID_APIKEY", 
            "SENDGRID_SECRET", "SG_API_KEY",
            "sendgrid_api_key", "sendgrid_key", "sendgrid_apikey",
        ],
        value_pattern: r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}",
        require_pair: None,
        smtp_hosts: &["smtp.sendgrid.net"],
        base_score: 90,
    },
    ProviderSpec {
        id: "POSTMARK",
        driver_aliases: &["postmark"],
        key_names: &[
            "POSTMARK_SERVER_TOKEN", "POSTMARK_TOKEN", 
            "POSTMARK_API_TOKEN", "POSTMARK_KEY",
            "postmark_server_token", "postmark_token", "postmark_key",
        ],
        value_pattern: r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
        require_pair: None,
        smtp_hosts: &["smtp.postmarkapp.com"],
        base_score: 90,
    },
    ProviderSpec {
        id: "BREVO",
        driver_aliases: &["brevo", "sendinblue"],
        key_names: &[
            "BREVO_API_KEY", "BREVO_KEY", "BREVO_SMTP_KEY",
            "SENDINBLUE_API_KEY", "SENDINBLUE_KEY",
            "brevo_api_key", "brevo_key", "sendinblue_api_key",
        ],
        value_pattern: r"(?:xkeysib|xkeysibv3|xsmtpsib)-[0-9a-f]{64}-[A-Za-z0-9]{16}",
        require_pair: None,
        smtp_hosts: &["smtp-relay.brevo.com", "smtp-relay.sendinblue.com"],
        base_score: 90,
    },
    ProviderSpec {
        id: "RESEND",
        driver_aliases: &["resend"],
        key_names: &[
            "RESEND_API_KEY", "RESEND_KEY", "RESEND_APIKEY",
            "resend_api_key", "resend_key",
        ],
        value_pattern: r"re_[A-Za-z0-9]{24,}",
        require_pair: None,
        smtp_hosts: &["smtp.resend.com"],
        base_score: 90,
    },
    ProviderSpec {
        id: "MAILJET",
        driver_aliases: &["mailjet"],
        key_names: &[
            "MAILJET_API_KEY", "MAILJET_KEY",
            "mailjet_api_key", "mailjet_key",
        ],
        value_pattern: r"[a-f0-9]{32}",
        require_pair: Some((
            &["MAILJET_SECRET_KEY", "mailjet_secret_key"],
            r"[a-f0-9]{32}"
        )),
        smtp_hosts: &["in-v3.mailjet.com", "in.mailjet.com"],
        base_score: 90,
    },
    ProviderSpec {
        id: "MANDRILL",
        driver_aliases: &["mandrill"],
        key_names: &[
            "MANDRILL_API_KEY", "MANDRILL_KEY",
            "mandrill_api_key", "mandrill_key",
        ],
        value_pattern: r"[A-Za-z0-9_-]{22}$",  // Exactement 22 caractères + ancre fin
        require_pair: None,
        smtp_hosts: &["smtp.mandrillapp.com"],
        base_score: 90,
    },
    ProviderSpec {
        id: "SPARKPOST",
        driver_aliases: &["sparkpost"],
        key_names: &[
            "SPARKPOST_API_KEY", "SPARKPOST_KEY",
            "sparkpost_api_key", "sparkpost_key",
        ],
        value_pattern: r"[A-Fa-f0-9]{40}$",  // Hexadécimal 40 caractères + ancre fin
        require_pair: None,
        smtp_hosts: &["smtp.sparkpostmail.com"],
        base_score: 90,
    },
    ProviderSpec {
        id: "TWILIO",
        driver_aliases: &["twilio"],
        key_names: &[
            "TWILIO_ACCOUNT_SID",
            "twilio_account_sid",
        ],
        value_pattern: r"AC[a-f0-9]{32}",
        require_pair: Some((
            &["TWILIO_AUTH_TOKEN", "twilio_auth_token"],
            r"[a-f0-9]{32}"
        )),
        smtp_hosts: &[],
        base_score: 90,
    },
];

#[allow(dead_code)]
pub const PROVIDER_HOST_ONLY: &[(&str, &[&str])] = &[
    ("ZOHO", &["smtp.zoho.com", "smtp.zoho.eu"]),
    ("OVH", &["ssl0.ovh.net", "mail.ovh.net"]),
    ("IONOS", &["smtp.ionos.com", "smtp.1and1.com"]),
    ("GANDI", &["mail.gandi.net"]),
    ("INFOMANIAK", &["mail.infomaniak.com"]),
    ("HOSTINGER", &["smtp.hostinger.com"]),
    ("GODADDY", &["smtpout.secureserver.net"]),
    ("YANDEX", &["smtp.yandex.com", "smtp.yandex.ru"]),
];

#[allow(dead_code)]
pub const KNOWN_DRIVERS: &[&str] = &[
    "mailgun", "sendgrid", "sg", "postmark", "brevo", "sendinblue",
    "resend", "mailjet", "mandrill", "sparkpost", "twilio",
    "smtp", "mail", "ses", "amazon-ses",
];

// ═══════════════════════════════════════════════════════════════════════════
// TABLES PARTAGÉES
// ═══════════════════════════════════════════════════════════════════════════

pub const G_HOST: &[&str] = &["host"];
pub const G_PORT: &[&str] = &["port"];
pub const G_USER: &[&str] = &["user", "username", "login"];
pub const G_PASS: &[&str] = &["password", "passwd", "pass", "pwd"];
#[allow(dead_code)]
pub const G_DOMAIN: &[&str] = &["domain"];
pub const G_APIKEY: &[&str] = &["api_key", "apiKey", "apikey", "key"];

pub const MAIL_PORTS: &[u16] = &[25, 465, 587, 2525, 2465, 5870, 1025, 1026];

#[allow(dead_code)]
pub const MAIL_TOKENS: &[&str] = &[
    "smtp", "mail", "mx", "email", "sendgrid", "mailgun", "mandrill", "mailjet",
    "postmark", "sparkpost", "brevo", "sendinblue", "zoho", "gmail", "outlook",
    "hotmail", "yandex", "protonmail", "ovh", "ionos", "gandi", "infomaniak",
    "hostinger", "secureserver", "ses", "amazonaws",
];

#[allow(dead_code)]
pub const PROVIDER_DOMAINS: &[&str] = &[
    "sendgrid.net", "mailgun.org", "brevo.com", "sendinblue.com", "gmail.com",
    "googlemail.com", "outlook.com", "hotmail.com", "yahoo.com", "zoho.com",
    "ionos.com", "ovh.net", "gandi.net", "amazonaws.com", "mailjet.com",
    "mandrillapp.com", "postmarkapp.com", "sparkpostmail.com", "secureserver.net",
    "hostinger.com",
];

#[allow(dead_code)]
pub const HINTS: &[&str] = &[
    "access", "secret", "key", "token", "password", "passwd", "pass", "user",
    "username", "login", "mail", "smtp", "host", "port", "from", "sender",
    "api", "auth", "credential", "aws", "stripe", "mailgun", "twilio",
    "sendgrid", "brevo", "sendinblue", "resend",
];

#[allow(dead_code)]
pub const PREFIXES: &[&str] = &[
    "AKIA", "ASIA", "AGPA", "AIDA", "AROA", "AIPA", "ANPA", "ANVA", "ABIA", "ACCA",
    "sk_live_", "rk_live_",
    "SG.", "key-", "xkeysib-", "re_",
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
    "glpat-", "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-",
    "AIza", "dop_v1_", "v1.0-", "shpat_", "npm_", "AC",
    "-----BEGIN",
];

// ═══════════════════════════════════════════════════════════════════════════
// KEYED_SPECS
// ═══════════════════════════════════════════════════════════════════════════

pub const KEYED_SPECS: &[KeyedSpec] = &[
    KeyedSpec {
        family: "AWS",
        specific_keys: &[
            "AWS_ACCESS_KEY_ID", "aws_access_key_id", "accessKeyId", "AccessKeyId",
            "access_key_id", "aws_access", "accessKey", "access_key",
        ],
        generic_keys: &[],
        value_pattern: r"((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{16})",
        base_score: 90,
    },
    KeyedSpec {
        family: "AWS_SECRET",
        specific_keys: &[
            "AWS_SECRET_ACCESS_KEY", "aws_secret_access_key", "secretAccessKey",
            "SecretAccessKey", "secret_access_key", "aws_secret", "secretKey", "secret_key",
        ],
        generic_keys: &[],
        value_pattern: r"([A-Za-z0-9+/]{40})",
        base_score: 90,
    },
    KeyedSpec {
        family: "SMTP_HOST",
        specific_keys: &[
            "MAIL_HOST", "mail_host", "mailHost", "Mail_Host",
            "SMTP_HOST", "smtp_host", "smtpHost",
            "mail_server", "mailServer",
        ],
        generic_keys: G_HOST,
        value_pattern: r"([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,})",
        base_score: 70,
    },
    KeyedSpec {
        family: "SMTP_PORT",
        specific_keys: &[
            "MAIL_PORT", "mail_port", "mailPort", "Mail_Port",
            "SMTP_PORT", "smtp_port", "smtpPort",
        ],
        generic_keys: G_PORT,
        value_pattern: r"(\d{2,5})",
        base_score: 50,
    },
    KeyedSpec {
        family: "SMTP_USER",
        specific_keys: &[
            "MAIL_USERNAME", "mail_username", "mailUsername", "Mail_Username",
            "SMTP_USER", "smtp_user", "smtpUser", "SMTP_USERNAME", "smtp_username",
        ],
        generic_keys: G_USER,
        value_pattern: r#"([^\s"']{1,128})"#,
        base_score: 60,
    },
    KeyedSpec {
        family: "SMTP_PASS",
        specific_keys: &[
            "MAIL_PASSWORD", "mail_password", "mailPassword", "Mail_Password",
            "SMTP_PASS", "smtp_pass", "smtpPass", "SMTP_PASSWORD", "smtp_password",
        ],
        generic_keys: G_PASS,
        value_pattern: r#"([^\s"']{4,128})"#,
        base_score: 75,
    },
    KeyedSpec {
        family: "MAILGUN_KEY",
        specific_keys: &[
            "MAILGUN_API_KEY", "mailgun_api_key", "mailgunApiKey",
            "MAILGUN_KEY", "mailgun_key", "mailgunKey",
        ],
        generic_keys: G_APIKEY,
        value_pattern: r"(key-[a-f0-9]{32})",
        base_score: 85,
    },
    // MAILGUN_DOMAIN DÉSACTIVÉ - trop de faux positifs (détecte n'importe quel domaine)
    // KeyedSpec {
    //     family: "MAILGUN_DOMAIN",
    //     specific_keys: &[
    //         "MAILGUN_DOMAIN", "mailgun_domain", "mailgunDomain",
    //     ],
    //     generic_keys: G_DOMAIN,
    //     value_pattern: r"([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,})",
    //     base_score: 30,
    // },
    KeyedSpec {
        family: "SENDGRID_KEY",
        specific_keys: &[
            "SENDGRID_API_KEY", "sendgrid_api_key", "sendgridApiKey",
            "SENDGRID_KEY", "sendgrid_key", "sendgridKey",
            "sendgrid",
        ],
        generic_keys: &[],
        value_pattern: r"(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})",
        base_score: 85,
    },
    KeyedSpec {
        family: "STRIPE_KEY",
        specific_keys: &[
            "STRIPE_SECRET", "stripe_secret", "stripeSecret",
            "STRIPE_KEY", "stripe_key", "stripeKey",
            "stripe",
        ],
        generic_keys: &[],
        value_pattern: r"((?:sk_live_|rk_live_)[A-Za-z0-9]{24,})",
        base_score: 85,
    },
    KeyedSpec {
        family: "BREVO_KEY",
        specific_keys: &[
            "BREVO_KEY", "brevo_key", "brevoKey",
            "SENDINBLUE_KEY", "sendinblue_key", "sendinblueKey",
        ],
        generic_keys: &[],
        value_pattern: r"(xkeysib-[0-9a-f]{64}-[A-Za-z0-9]{16})",
        base_score: 85,
    },
    KeyedSpec {
        family: "RESEND_KEY",
        specific_keys: &[
            "RESEND_API_KEY", "resend_api_key", "resendApiKey",
            "RESEND_KEY", "resend_key", "resendKey",
        ],
        generic_keys: &[],
        value_pattern: r"(re_[A-Za-z0-9]{24,})",
        base_score: 85,
    },
    KeyedSpec {
        family: "POSTMARK_KEY",
        specific_keys: &[
            "POSTMARK_SERVER_TOKEN", "postmark_server_token", "postmarkServerToken",
            "POSTMARK_KEY", "postmark_key", "postmarkKey",
        ],
        generic_keys: &[],
        value_pattern: r"([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})",
        base_score: 85,
    },
    KeyedSpec {
        family: "TWILIO_SID",
        specific_keys: &[
            "TWILIO_SID", "twilio_sid", "twilioSid",
            "TWILIO_ACCOUNT_SID", "twilio_account_sid", "twilioAccountSid",
            "account_sid", "accountSid",
        ],
        generic_keys: &[],
        value_pattern: r"(AC[a-f0-9]{32})",
        base_score: 80,
    },
    KeyedSpec {
        family: "TWILIO_TOKEN",
        specific_keys: &[
            "TWILIO_AUTH_TOKEN", "twilio_auth_token", "twilioAuthToken",
            "TWILIO_TOKEN", "twilio_token", "twilioToken",
            "auth_token", "authToken",
        ],
        generic_keys: &[],
        value_pattern: r"([a-f0-9]{32})",
        base_score: 80,
    },
];

// ═══════════════════════════════════════════════════════════════════════════
// BARE_SPECS
// ═══════════════════════════════════════════════════════════════════════════

pub const BARE_SPECS: &[BareSpec] = &[
    BareSpec {
        family: "AWS",
        pattern: r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{16})\b",
        base_score: 85,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "STRIPE_KEY",
        pattern: r"\b((?:sk_live_|rk_live_)[A-Za-z0-9]{24,})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "SENDGRID_KEY",
        pattern: r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "MAILGUN_KEY",
        pattern: r"\b(key-[a-f0-9]{32})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "BREVO_KEY",
        pattern: r"\b(xkeysib-[0-9a-f]{64}-[A-Za-z0-9]{16})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "RESEND_KEY",
        pattern: r"\b(re_[A-Za-z0-9]{24,})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "GITHUB_TOKEN",
        pattern: r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{82})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "GITLAB_TOKEN",
        pattern: r"\b(glpat-[A-Za-z0-9_-]{20,})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "SLACK_TOKEN",
        pattern: r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "TELEGRAM_BOT",
        pattern: r"\b(\d{9,10}:[A-Za-z0-9_-]{35})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "GOOGLE_API",
        pattern: r"\b(AIza[0-9A-Za-z_-]{35})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "DIGITALOCEAN_TOKEN",
        pattern: r"\b(dop_v1_[a-f0-9]{64})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "CLOUDFLARE_TOKEN",
        pattern: r"\b(v1\.0-[A-Za-z0-9_-]{40,})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "SHOPIFY_TOKEN",
        pattern: r"\b(shpat_[a-f0-9]{32})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "NPM_TOKEN",
        pattern: r"\b(npm_[A-Za-z0-9]{36})\b",
        base_score: 90,
        strength: Strength::Specific,
    },
    BareSpec {
        family: "PEM_KEY",
        pattern: r"(-----BEGIN [A-Z ]+ PRIVATE KEY-----)",
        base_score: 95,
        strength: Strength::Specific,
    },
];