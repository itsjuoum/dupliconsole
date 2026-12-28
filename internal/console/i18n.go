package console

import (
	"net/http"
	"strconv"
	"strings"
)

type localeInfo struct {
	Code string
	Name string
}

var localeCatalogOrder = []string{"en", "fr", "de", "es", "pt-PT", "hi", "zh-CN"}

var localeCatalogNames = map[string]string{
	"en": "English", "fr": "Français", "de": "Deutsch", "es": "Español",
	"pt-PT": "Português (Portugal)", "hi": "हिन्दी", "zh-CN": "简体中文",
}

var localeTranslations = map[string]map[string]string{
	"en": {
		"nav.manage": "Manage", "nav.console": "Console", "nav.overview": "Overview", "nav.machines": "Machines",
		"nav.jobs": "Backup Jobs", "nav.alerts": "Alert Center", "nav.events": "Event Logs", "nav.preferences": "Preferences",
		"nav.configs": "Configurations", "nav.users": "Users", "nav.teams": "Teams", "nav.organizations": "Organizations",
		"nav.logs": "Application Logs", "nav.settings": "Settings",
		"account.admin": "Administrator", "account.user": "Read-only user", "account.signout": "Sign out",
		"org.label": "Organization", "org.switch": "Switch",
		"login.eyebrow": "Console access", "login.title": "Sign in",
		"login.subtitle": "Review Duplicati machines, backup runs and alerts from one console.",
		"login.username": "Username", "login.password": "Password", "login.submit": "Sign in", "login.sso": "Sign in with", "login.or": "or",
		"login.foot":  "Self-hosted. Your machine data stays on this server.",
		"prefs.title": "Preferences", "prefs.subtitle": "Display preferences are stored on your user account and apply to every browser and session.",
		"prefs.display_title": "Display and language",
		"prefs.display_sub":   "Theme, table density, table row count and the page shown after sign-in. The top-bar theme toggle also saves the theme choice here.",
		"prefs.theme":         "Color theme", "prefs.density": "Table density", "prefs.language": "Language",
		"prefs.landing": "Landing page after sign-in", "prefs.save": "Save preferences",
		"prefs.theme_system": "Follow system", "prefs.theme_light": "Light", "prefs.theme_dark": "Dark",
		"prefs.density_comfortable": "Comfortable", "prefs.density_compact": "Compact",
	},
	"fr": {
		"nav.manage": "Gérer", "nav.console": "Console", "nav.overview": "Aperçu", "nav.machines": "Machines",
		"nav.jobs": "Tâches de sauvegarde", "nav.alerts": "Centre d'alertes", "nav.events": "Journaux d'événements",
		"nav.preferences": "Préférences", "nav.configs": "Configurations", "nav.users": "Utilisateurs",
		"nav.teams": "Équipes", "nav.organizations": "Organisations", "nav.logs": "Journaux d'application",
		"nav.settings":  "Paramètres",
		"account.admin": "Administrateur", "account.user": "Utilisateur en lecture seule", "account.signout": "Se déconnecter",
		"org.label": "Organisation", "org.switch": "Changer",
		"login.eyebrow": "Accès à la console", "login.title": "Se connecter",
		"login.subtitle": "Consultez les machines Duplicati, les exécutions de sauvegarde et les alertes depuis une seule console.",
		"login.username": "Nom d'utilisateur", "login.password": "Mot de passe", "login.submit": "Se connecter", "login.sso": "Se connecter avec", "login.or": "ou",
		"login.foot":  "Auto-hébergé. Vos données machines restent sur ce serveur.",
		"prefs.title": "Préférences", "prefs.subtitle": "Les préférences d'affichage sont enregistrées sur votre compte et s'appliquent à tous les navigateurs et sessions.",
		"prefs.display_title": "Affichage et langue",
		"prefs.display_sub":   "Thème, densité des tableaux, nombre de lignes et page affichée après connexion. Le bouton de thème de la barre supérieure enregistre aussi ce choix ici.",
		"prefs.theme":         "Thème de couleur", "prefs.density": "Densité des tableaux", "prefs.language": "Langue",
		"prefs.landing": "Page après connexion", "prefs.save": "Enregistrer les préférences",
		"prefs.theme_system": "Suivre le système", "prefs.theme_light": "Clair", "prefs.theme_dark": "Sombre",
		"prefs.density_comfortable": "Confortable", "prefs.density_compact": "Compacte",
	},
	"de": {
		"nav.manage": "Verwalten", "nav.console": "Konsole", "nav.overview": "Übersicht", "nav.machines": "Maschinen",
		"nav.jobs": "Sicherungsaufträge", "nav.alerts": "Alarmzentrale", "nav.events": "Ereignisprotokolle",
		"nav.preferences": "Präferenzen", "nav.configs": "Konfigurationen", "nav.users": "Benutzer",
		"nav.teams": "Teams", "nav.organizations": "Organisationen", "nav.logs": "Anwendungsprotokolle",
		"nav.settings":  "Einstellungen",
		"account.admin": "Administrator", "account.user": "Lesebenutzer", "account.signout": "Abmelden",
		"org.label": "Organisation", "org.switch": "Wechseln",
		"login.eyebrow": "Konsolenzugriff", "login.title": "Anmelden",
		"login.subtitle": "Überwachen Sie Duplicati-Maschinen, Sicherungsläufe und Alarme in einer Konsole.",
		"login.username": "Benutzername", "login.password": "Passwort", "login.submit": "Anmelden", "login.sso": "Anmelden mit", "login.or": "oder",
		"login.foot":  "Selbst gehostet. Ihre Maschinendaten bleiben auf diesem Server.",
		"prefs.title": "Präferenzen", "prefs.subtitle": "Anzeigepräferenzen werden in Ihrem Benutzerkonto gespeichert und gelten für alle Browser und Sitzungen.",
		"prefs.display_title": "Anzeige und Sprache",
		"prefs.display_sub":   "Design, Tabellendichte, Zeilenanzahl und Startseite nach der Anmeldung. Die Design-Schaltfläche oben speichert die Auswahl ebenfalls hier.",
		"prefs.theme":         "Farbschema", "prefs.density": "Tabellendichte", "prefs.language": "Sprache",
		"prefs.landing": "Startseite nach Anmeldung", "prefs.save": "Präferenzen speichern",
		"prefs.theme_system": "System folgen", "prefs.theme_light": "Hell", "prefs.theme_dark": "Dunkel",
		"prefs.density_comfortable": "Komfortabel", "prefs.density_compact": "Kompakt",
	},
	"es": {
		"nav.manage": "Gestionar", "nav.console": "Consola", "nav.overview": "Resumen", "nav.machines": "Máquinas",
		"nav.jobs": "Trabajos de copia", "nav.alerts": "Centro de alertas", "nav.events": "Registros de eventos",
		"nav.preferences": "Preferencias", "nav.configs": "Configuraciones", "nav.users": "Usuarios",
		"nav.teams": "Equipos", "nav.organizations": "Organizaciones", "nav.logs": "Registros de la aplicación",
		"nav.settings":  "Configuración",
		"account.admin": "Administrador", "account.user": "Usuario de solo lectura", "account.signout": "Cerrar sesión",
		"org.label": "Organización", "org.switch": "Cambiar",
		"login.eyebrow": "Acceso a la consola", "login.title": "Iniciar sesión",
		"login.subtitle": "Revise máquinas de Duplicati, ejecuciones de copia y alertas desde una sola consola.",
		"login.username": "Usuario", "login.password": "Contraseña", "login.submit": "Iniciar sesión", "login.sso": "Iniciar sesión con", "login.or": "o",
		"login.foot":  "Autoalojado. Los datos de sus máquinas permanecen en este servidor.",
		"prefs.title": "Preferencias", "prefs.subtitle": "Las preferencias de visualización se guardan en su cuenta y se aplican a todos los navegadores y sesiones.",
		"prefs.display_title": "Visualización e idioma",
		"prefs.display_sub":   "Tema, densidad de tablas, filas y página tras iniciar sesión. El botón de tema de la barra superior también guarda aquí la elección.",
		"prefs.theme":         "Tema de color", "prefs.density": "Densidad de tabla", "prefs.language": "Idioma",
		"prefs.landing": "Página tras iniciar sesión", "prefs.save": "Guardar preferencias",
		"prefs.theme_system": "Seguir sistema", "prefs.theme_light": "Claro", "prefs.theme_dark": "Oscuro",
		"prefs.density_comfortable": "Cómoda", "prefs.density_compact": "Compacta",
	},
	"pt-PT": {
		"nav.manage": "Gerir", "nav.console": "Consola", "nav.overview": "Visão geral", "nav.machines": "Máquinas",
		"nav.jobs": "Tarefas de cópia de segurança", "nav.alerts": "Centro de alertas", "nav.events": "Registos de eventos",
		"nav.preferences": "Preferências", "nav.configs": "Definições de backup", "nav.users": "Utilizadores",
		"nav.teams": "Equipas", "nav.organizations": "Organizações", "nav.logs": "Registos da aplicação",
		"nav.settings":  "Definições",
		"account.admin": "Administrador", "account.user": "Utilizador só de leitura", "account.signout": "Terminar sessão",
		"org.label": "Organização", "org.switch": "Mudar",
		"login.eyebrow": "Acesso à consola", "login.title": "Iniciar sessão",
		"login.subtitle": "Acompanhe máquinas Duplicati, execuções de cópia de segurança e alertas numa única consola.",
		"login.username": "Utilizador", "login.password": "Palavra-passe", "login.submit": "Iniciar sessão", "login.sso": "Iniciar sessão com", "login.or": "ou",
		"login.foot":  "Auto-alojado. Os dados das suas máquinas ficam neste servidor.",
		"prefs.title": "Preferências", "prefs.subtitle": "As preferências de apresentação ficam na sua conta e aplicam-se a todos os navegadores e sessões.",
		"prefs.display_title": "Apresentação e idioma",
		"prefs.display_sub":   "Tema, densidade das tabelas, número de linhas e página apresentada após iniciar sessão. O botão de tema na barra superior também guarda aqui a escolha.",
		"prefs.theme":         "Tema de cor", "prefs.density": "Densidade da tabela", "prefs.language": "Idioma",
		"prefs.landing": "Página inicial após iniciar sessão", "prefs.save": "Guardar preferências",
		"prefs.theme_system": "Seguir o sistema", "prefs.theme_light": "Claro", "prefs.theme_dark": "Escuro",
		"prefs.density_comfortable": "Confortável", "prefs.density_compact": "Compacta",
	},
	"hi": {
		"nav.manage": "प्रबंधन", "nav.console": "कंसोल", "nav.overview": "अवलोकन", "nav.machines": "मशीनें",
		"nav.jobs": "बैकअप कार्य", "nav.alerts": "अलर्ट केंद्र", "nav.events": "इवेंट लॉग",
		"nav.preferences": "प्राथमिकताएँ", "nav.configs": "कॉन्फ़िगरेशन", "nav.users": "उपयोगकर्ता",
		"nav.teams": "टीमें", "nav.organizations": "संगठन", "nav.logs": "एप्लिकेशन लॉग",
		"nav.settings":  "सेटिंग्स",
		"account.admin": "प्रशासक", "account.user": "केवल-पढ़ने वाला उपयोगकर्ता", "account.signout": "साइन आउट",
		"org.label": "संगठन", "org.switch": "बदलें",
		"login.eyebrow": "कंसोल एक्सेस", "login.title": "साइन इन करें",
		"login.subtitle": "एक ही कंसोल से Duplicati मशीनें, बैकअप रन और अलर्ट देखें।",
		"login.username": "उपयोगकर्ता नाम", "login.password": "पासवर्ड", "login.submit": "साइन इन करें", "login.sso": "इसके साथ साइन इन करें", "login.or": "या",
		"login.foot":  "स्व-होस्टेड। आपका मशीन डेटा इसी सर्वर पर रहता है।",
		"prefs.title": "प्राथमिकताएँ", "prefs.subtitle": "प्रदर्शन प्राथमिकताएँ आपके खाते में सहेजी जाती हैं और सभी ब्राउज़र व सत्रों पर लागू होती हैं।",
		"prefs.display_title": "प्रदर्शन और भाषा",
		"prefs.display_sub":   "थीम, तालिका घनत्व, पंक्ति संख्या और साइन-इन के बाद का पृष्ठ। शीर्ष बार का थीम टॉगल भी चयन यहाँ सहेजता है।",
		"prefs.theme":         "रंग थीम", "prefs.density": "तालिका घनत्व", "prefs.language": "भाषा",
		"prefs.landing": "साइन-इन के बाद पृष्ठ", "prefs.save": "प्राथमिकताएँ सहेजें",
		"prefs.theme_system": "सिस्टम का अनुसरण", "prefs.theme_light": "हल्का", "prefs.theme_dark": "गहरा",
		"prefs.density_comfortable": "आरामदायक", "prefs.density_compact": "संक्षिप्त",
	},
	"zh-CN": {
		"nav.manage": "管理", "nav.console": "控制台", "nav.overview": "概览", "nav.machines": "机器",
		"nav.jobs": "备份任务", "nav.alerts": "警报中心", "nav.events": "事件日志",
		"nav.preferences": "偏好设置", "nav.configs": "配置", "nav.users": "用户",
		"nav.teams": "团队", "nav.organizations": "组织", "nav.logs": "应用日志",
		"nav.settings":  "设置",
		"account.admin": "管理员", "account.user": "只读用户", "account.signout": "退出登录",
		"org.label": "组织", "org.switch": "切换",
		"login.eyebrow": "控制台访问", "login.title": "登录",
		"login.subtitle": "在一个控制台中查看 Duplicati 机器、备份运行和警报。",
		"login.username": "用户名", "login.password": "密码", "login.submit": "登录", "login.sso": "使用以下方式登录", "login.or": "或",
		"login.foot":  "自托管。您的机器数据保留在此服务器上。",
		"prefs.title": "偏好设置", "prefs.subtitle": "显示偏好保存在您的账户中，并应用于所有浏览器和会话。",
		"prefs.display_title": "显示与语言",
		"prefs.display_sub":   "主题、表格密度、行数和登录后页面。顶部主题按钮也会在此保存所选主题。",
		"prefs.theme":         "颜色主题", "prefs.density": "表格密度", "prefs.language": "语言",
		"prefs.landing": "登录后页面", "prefs.save": "保存偏好",
		"prefs.theme_system": "跟随系统", "prefs.theme_light": "浅色", "prefs.theme_dark": "深色",
		"prefs.density_comfortable": "舒适", "prefs.density_compact": "紧凑",
	},
}

func supportedLocale(code string) bool {
	_, ok := localeTranslations[code]
	return ok
}

func translateText(lang, key string) string {
	allCatalogs := []map[string]map[string]string{localeTranslations, localePageTranslations, localeDetailTranslations, localeUITranslations}
	for _, catalogs := range allCatalogs {
		if catalog, ok := catalogs[lang]; ok {
			if value, ok := catalog[key]; ok && value != "" {
				return value
			}
		}
	}
	for _, catalogs := range allCatalogs {
		if value, ok := catalogs["en"][key]; ok && value != "" {
			return value
		}
	}
	return key
}

func negotiateLanguage(r *http.Request) string {
	if r == nil {
		return "en"
	}
	raw := strings.TrimSpace(r.Header.Get("Accept-Language"))
	if raw == "" {
		return "en"
	}
	best, bestQ := "en", 0.0
	for _, part := range strings.Split(raw, ",") {
		fields := strings.Split(strings.TrimSpace(part), ";")
		tag := strings.TrimSpace(fields[0])
		q := 1.0
		for _, f := range fields[1:] {
			if strings.HasPrefix(strings.TrimSpace(f), "q=") {
				if v, err := strconv.ParseFloat(strings.TrimSpace(f)[2:], 64); err == nil {
					q = v
				}
			}
		}
		normalized := tag
		switch {
		case strings.HasPrefix(strings.ToLower(tag), "pt"):
			normalized = "pt-PT"
		case strings.HasPrefix(strings.ToLower(tag), "zh"):
			normalized = "zh-CN"
		default:
			lower := strings.ToLower(tag)
			if i := strings.IndexByte(lower, '-'); i > 0 {
				lower = lower[:i]
			}
			switch lower {
			case "fr", "de", "es", "hi", "en":
				normalized = lower
			}
		}
		if supportedLocale(normalized) && q > bestQ {
			best, bestQ = normalized, q
		}
	}
	return best
}
