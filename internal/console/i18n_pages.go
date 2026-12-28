package console

func translatePageTitle(lang, title string) string {
	key := ""
	switch title {
	case "Overview":
		key = "nav.overview"
	case "Machines":
		key = "nav.machines"
	case "Backup Jobs":
		key = "nav.jobs"
	case "Alert Center":
		key = "nav.alerts"
	case "Alert Cases":
		key = "cases.heading"
	case "Event Logs":
		key = "nav.events"
	case "Preferences":
		key = "prefs.title"
	case "Configurations":
		key = "nav.configs"
	case "Users":
		key = "nav.users"
	case "Teams":
		key = "nav.teams"
	case "Organizations":
		key = "nav.organizations"
	case "Application Logs":
		key = "nav.logs"
	case "Settings":
		key = "nav.settings"
	case "Sign in":
		key = "login.title"
	}
	if key == "" {
		return translateText(lang, title)
	}
	return translateText(lang, key)
}

// localePageTranslations holds shared page, table and action labels migrated
// from the main templates into the localization catalogs.
var localePageTranslations = map[string]map[string]string{
	"en": {
		"common.save": "Save", "common.cancel": "Cancel", "common.delete": "Delete", "common.open": "Open",
		"common.search": "Search", "common.apply_filters": "Apply filters", "common.clear": "Clear",
		"common.export_csv": "Export CSV", "common.export_json": "Export JSON", "common.status": "Status",
		"common.machine": "Machine", "common.backup_job": "Backup job", "common.started": "Started",
		"common.duration": "Duration", "common.storage": "Storage", "common.uploaded": "Uploaded",
		"common.result": "Result", "common.warnings_errors": "Warn / err", "common.details": "Details",
		"common.edit": "Edit", "common.actions": "Actions", "common.when": "When", "common.event": "Event",
		"common.detail": "Detail", "common.name": "Name", "common.created": "Created", "common.expires": "Expires",
		"common.role": "Role", "common.all_statuses": "All statuses", "common.all_groups": "All groups",
		"common.all_machines": "All machines", "common.newest_first": "Newest first", "common.oldest_first": "Oldest first",
		"dashboard.fleet_summary": "Fleet summary", "dashboard.fleet_totals": "Fleet totals",
		"dashboard.active_jobs": "Active jobs", "dashboard.pending_approvals": "Pending approvals",
		"dashboard.recent_activity": "Recent activity", "dashboard.recent_runs": "Recent backup runs",
		"machines.pending": "Waiting for approval", "machines.columns": "Columns",
		"alerts.heading": "Alerts", "alerts.history": "History", "alerts.active": "Active",
		"alerts.acknowledge": "Acknowledge", "alerts.resolve": "Resolve",
		"cases.heading": "Alert cases", "cases.open": "Open", "cases.resolved": "Resolved", "cases.all": "All",
		"settings.notifications": "Notifications", "settings.daily_summary": "Daily summary email",
		"settings.sso": "Single sign-on (OpenID Connect)", "settings.psa": "PSA ticketing webhook",
		"settings.confidential": "Confidential processing mode", "settings.api_keys": "API keys",
		"settings.version": "Duplicati version channel", "run.no_runs": "No backup runs match this view.",
		"jobs.heading": "Backup runs",
	},
	"fr": {
		"common.save": "Enregistrer", "common.cancel": "Annuler", "common.delete": "Supprimer", "common.open": "Ouvrir",
		"common.search": "Rechercher", "common.apply_filters": "Appliquer les filtres", "common.clear": "Effacer",
		"common.export_csv": "Exporter CSV", "common.export_json": "Exporter JSON", "common.status": "Statut",
		"common.machine": "Machine", "common.backup_job": "Tâche de sauvegarde", "common.started": "Démarré",
		"common.duration": "Durée", "common.storage": "Stockage", "common.uploaded": "Téléversé",
		"common.result": "Résultat", "common.warnings_errors": "Avert. / err", "common.details": "Détails",
		"common.edit": "Modifier", "common.actions": "Actions", "common.when": "Quand", "common.event": "Événement",
		"common.detail": "Détail", "common.name": "Nom", "common.created": "Créé", "common.expires": "Expire",
		"common.role": "Rôle", "common.all_statuses": "Tous les statuts", "common.all_groups": "Tous les groupes",
		"common.all_machines": "Toutes les machines", "common.newest_first": "Plus récents d'abord",
		"common.oldest_first":     "Plus anciens d'abord",
		"dashboard.fleet_summary": "Résumé de la flotte", "dashboard.fleet_totals": "Totaux de la flotte",
		"dashboard.active_jobs": "Tâches actives", "dashboard.pending_approvals": "Approbations en attente",
		"dashboard.recent_activity": "Activité récente", "dashboard.recent_runs": "Dernières exécutions de sauvegarde",
		"machines.pending": "En attente d'approbation", "machines.columns": "Colonnes",
		"alerts.heading": "Alertes", "alerts.history": "Historique", "alerts.active": "Actif",
		"alerts.acknowledge": "Acquitter", "alerts.resolve": "Résoudre",
		"cases.heading": "Cas d'alerte", "cases.open": "Ouverts", "cases.resolved": "Résolus", "cases.all": "Tous",
		"settings.notifications": "Notifications", "settings.daily_summary": "Résumé quotidien par e-mail",
		"settings.sso": "Authentification unique (OpenID Connect)", "settings.psa": "Webhook de tickets PSA",
		"settings.confidential": "Mode de traitement confidentiel", "settings.api_keys": "Clés API",
		"settings.version": "Canal de versions Duplicati", "run.no_runs": "Aucune exécution de sauvegarde ne correspond à cette vue.",
		"jobs.heading": "Exécutions de sauvegarde",
	},
	"de": {
		"common.save": "Speichern", "common.cancel": "Abbrechen", "common.delete": "Löschen", "common.open": "Öffnen",
		"common.search": "Suchen", "common.apply_filters": "Filter anwenden", "common.clear": "Zurücksetzen",
		"common.export_csv": "CSV exportieren", "common.export_json": "JSON exportieren", "common.status": "Status",
		"common.machine": "Maschine", "common.backup_job": "Sicherungsauftrag", "common.started": "Gestartet",
		"common.duration": "Dauer", "common.storage": "Speicher", "common.uploaded": "Hochgeladen",
		"common.result": "Ergebnis", "common.warnings_errors": "Warn. / Fehler", "common.details": "Details",
		"common.edit": "Bearbeiten", "common.actions": "Aktionen", "common.when": "Wann", "common.event": "Ereignis",
		"common.detail": "Detail", "common.name": "Name", "common.created": "Erstellt", "common.expires": "Läuft ab",
		"common.role": "Rolle", "common.all_statuses": "Alle Status", "common.all_groups": "Alle Gruppen",
		"common.all_machines": "Alle Maschinen", "common.newest_first": "Neueste zuerst", "common.oldest_first": "Älteste zuerst",
		"dashboard.fleet_summary": "Flottenübersicht", "dashboard.fleet_totals": "Flottensummen",
		"dashboard.active_jobs": "Aktive Aufträge", "dashboard.pending_approvals": "Ausstehende Genehmigungen",
		"dashboard.recent_activity": "Letzte Aktivität", "dashboard.recent_runs": "Letzte Sicherungsläufe",
		"machines.pending": "Warten auf Genehmigung", "machines.columns": "Spalten",
		"alerts.heading": "Alarme", "alerts.history": "Verlauf", "alerts.active": "Aktiv",
		"alerts.acknowledge": "Bestätigen", "alerts.resolve": "Lösen",
		"cases.heading": "Alarmfälle", "cases.open": "Offen", "cases.resolved": "Gelöst", "cases.all": "Alle",
		"settings.notifications": "Benachrichtigungen", "settings.daily_summary": "Tägliche Zusammenfassung per E-Mail",
		"settings.sso": "Single Sign-On (OpenID Connect)", "settings.psa": "PSA-Ticketing-Webhook",
		"settings.confidential": "Vertraulicher Verarbeitungsmodus", "settings.api_keys": "API-Schlüssel",
		"settings.version": "Duplicati-Versionskanal", "run.no_runs": "Keine Sicherungsläufe passen zu dieser Ansicht.",
		"jobs.heading": "Sicherungsläufe",
	},
	"es": {
		"common.save": "Guardar", "common.cancel": "Cancelar", "common.delete": "Eliminar", "common.open": "Abrir",
		"common.search": "Buscar", "common.apply_filters": "Aplicar filtros", "common.clear": "Limpiar",
		"common.export_csv": "Exportar CSV", "common.export_json": "Exportar JSON", "common.status": "Estado",
		"common.machine": "Máquina", "common.backup_job": "Trabajo de copia", "common.started": "Iniciado",
		"common.duration": "Duración", "common.storage": "Almacenamiento", "common.uploaded": "Subido",
		"common.result": "Resultado", "common.warnings_errors": "Aviso / error", "common.details": "Detalles",
		"common.edit": "Editar", "common.actions": "Acciones", "common.when": "Cuándo", "common.event": "Evento",
		"common.detail": "Detalle", "common.name": "Nombre", "common.created": "Creado", "common.expires": "Caduca",
		"common.role": "Rol", "common.all_statuses": "Todos los estados", "common.all_groups": "Todos los grupos",
		"common.all_machines": "Todas las máquinas", "common.newest_first": "Más recientes primero",
		"common.oldest_first":     "Más antiguos primero",
		"dashboard.fleet_summary": "Resumen de la flota", "dashboard.fleet_totals": "Totales de la flota",
		"dashboard.active_jobs": "Trabajos activos", "dashboard.pending_approvals": "Aprobaciones pendientes",
		"dashboard.recent_activity": "Actividad reciente", "dashboard.recent_runs": "Últimas ejecuciones de copia",
		"machines.pending": "Esperando aprobación", "machines.columns": "Columnas",
		"alerts.heading": "Alertas", "alerts.history": "Historial", "alerts.active": "Activas",
		"alerts.acknowledge": "Reconocer", "alerts.resolve": "Resolver",
		"cases.heading": "Casos de alerta", "cases.open": "Abiertos", "cases.resolved": "Resueltos", "cases.all": "Todos",
		"settings.notifications": "Notificaciones", "settings.daily_summary": "Correo de resumen diario",
		"settings.sso": "Inicio de sesión único (OpenID Connect)", "settings.psa": "Webhook de tickets PSA",
		"settings.confidential": "Modo de procesamiento confidencial", "settings.api_keys": "Claves API",
		"settings.version": "Canal de versiones de Duplicati", "run.no_runs": "Ninguna ejecución de copia coincide con esta vista.",
		"jobs.heading": "Ejecuciones de copia",
	},
	"pt-PT": {
		"common.save": "Guardar", "common.cancel": "Cancelar", "common.delete": "Eliminar", "common.open": "Abrir",
		"common.search": "Pesquisar", "common.apply_filters": "Aplicar filtros", "common.clear": "Limpar",
		"common.export_csv": "Exportar CSV", "common.export_json": "Exportar JSON", "common.status": "Estado",
		"common.machine": "Máquina", "common.backup_job": "Tarefa de cópia de segurança", "common.started": "Iniciado",
		"common.duration": "Duração", "common.storage": "Armazenamento", "common.uploaded": "Carregado",
		"common.result": "Resultado", "common.warnings_errors": "Aviso / erro", "common.details": "Detalhes",
		"common.edit": "Editar", "common.actions": "Ações", "common.when": "Quando", "common.event": "Evento",
		"common.detail": "Detalhe", "common.name": "Nome", "common.created": "Criado", "common.expires": "Expira",
		"common.role": "Perfil", "common.all_statuses": "Todos os estados", "common.all_groups": "Todos os grupos",
		"common.all_machines": "Todas as máquinas", "common.newest_first": "Mais recentes primeiro",
		"common.oldest_first":     "Mais antigos primeiro",
		"dashboard.fleet_summary": "Resumo do parque", "dashboard.fleet_totals": "Totais do parque",
		"dashboard.active_jobs": "Tarefas ativas", "dashboard.pending_approvals": "Aprovações pendentes",
		"dashboard.recent_activity": "Atividade recente", "dashboard.recent_runs": "Últimas execuções de cópia de segurança",
		"machines.pending": "A aguardar aprovação", "machines.columns": "Colunas",
		"alerts.heading": "Alertas", "alerts.history": "Histórico", "alerts.active": "Ativos",
		"alerts.acknowledge": "Reconhecer", "alerts.resolve": "Resolver",
		"cases.heading": "Casos de alerta", "cases.open": "Abertos", "cases.resolved": "Resolvidos", "cases.all": "Todos",
		"settings.notifications": "Notificações", "settings.daily_summary": "E-mail de resumo diário",
		"settings.sso": "Início de sessão único (OpenID Connect)", "settings.psa": "Webhook de tickets PSA",
		"settings.confidential": "Modo de processamento confidencial", "settings.api_keys": "Chaves de API",
		"settings.version": "Canal de versões do Duplicati", "run.no_runs": "Nenhuma execução de cópia de segurança corresponde a esta vista.",
		"jobs.heading": "Execuções de cópia de segurança",
	},
	"hi": {
		"common.save": "सहेजें", "common.cancel": "रद्द करें", "common.delete": "हटाएँ", "common.open": "खोलें",
		"common.search": "खोजें", "common.apply_filters": "फ़िल्टर लागू करें", "common.clear": "साफ़ करें",
		"common.export_csv": "CSV निर्यात करें", "common.export_json": "JSON निर्यात करें", "common.status": "स्थिति",
		"common.machine": "मशीन", "common.backup_job": "बैकअप कार्य", "common.started": "शुरू हुआ",
		"common.duration": "अवधि", "common.storage": "स्टोरेज", "common.uploaded": "अपलोड किया गया",
		"common.result": "परिणाम", "common.warnings_errors": "चेतावनी / त्रुटि", "common.details": "विवरण",
		"common.edit": "संपादित करें", "common.actions": "क्रियाएँ", "common.when": "कब", "common.event": "इवेंट",
		"common.detail": "विवरण", "common.name": "नाम", "common.created": "बनाया गया", "common.expires": "समाप्त होता है",
		"common.role": "भूमिका", "common.all_statuses": "सभी स्थितियाँ", "common.all_groups": "सभी समूह",
		"common.all_machines": "सभी मशीनें", "common.newest_first": "नवीनतम पहले", "common.oldest_first": "सबसे पुराने पहले",
		"dashboard.fleet_summary": "फ़्लीट सारांश", "dashboard.fleet_totals": "फ़्लीट कुल",
		"dashboard.active_jobs": "सक्रिय कार्य", "dashboard.pending_approvals": "लंबित अनुमोदन",
		"dashboard.recent_activity": "हाल की गतिविधि", "dashboard.recent_runs": "हाल के बैकअप रन",
		"machines.pending": "अनुमोदन की प्रतीक्षा", "machines.columns": "स्तंभ",
		"alerts.heading": "अलर्ट", "alerts.history": "इतिहास", "alerts.active": "सक्रिय",
		"alerts.acknowledge": "स्वीकार करें", "alerts.resolve": "समाधान करें",
		"cases.heading": "अलर्ट केस", "cases.open": "खुले", "cases.resolved": "समाधानित", "cases.all": "सभी",
		"settings.notifications": "सूचनाएँ", "settings.daily_summary": "दैनिक सारांश ईमेल",
		"settings.sso": "सिंगल साइन-ऑन (OpenID Connect)", "settings.psa": "PSA टिकटिंग वेबहुक",
		"settings.confidential": "गोपनीय प्रसंस्करण मोड", "settings.api_keys": "API कुंजियाँ",
		"settings.version": "Duplicati संस्करण चैनल", "run.no_runs": "इस दृश्य से कोई बैकअप रन मेल नहीं खाता।",
		"jobs.heading": "बैकअप रन",
	},
	"zh-CN": {
		"common.save": "保存", "common.cancel": "取消", "common.delete": "删除", "common.open": "打开",
		"common.search": "搜索", "common.apply_filters": "应用筛选", "common.clear": "清除",
		"common.export_csv": "导出 CSV", "common.export_json": "导出 JSON", "common.status": "状态",
		"common.machine": "机器", "common.backup_job": "备份任务", "common.started": "开始时间",
		"common.duration": "时长", "common.storage": "存储", "common.uploaded": "已上传",
		"common.result": "结果", "common.warnings_errors": "警告 / 错误", "common.details": "详情",
		"common.edit": "编辑", "common.actions": "操作", "common.when": "时间", "common.event": "事件",
		"common.detail": "详情", "common.name": "名称", "common.created": "创建时间", "common.expires": "过期时间",
		"common.role": "角色", "common.all_statuses": "所有状态", "common.all_groups": "所有分组",
		"common.all_machines": "所有机器", "common.newest_first": "最新优先", "common.oldest_first": "最早优先",
		"dashboard.fleet_summary": "机群摘要", "dashboard.fleet_totals": "机群总计",
		"dashboard.active_jobs": "活动任务", "dashboard.pending_approvals": "待审批",
		"dashboard.recent_activity": "最近活动", "dashboard.recent_runs": "最近备份运行",
		"machines.pending": "等待审批", "machines.columns": "列",
		"alerts.heading": "警报", "alerts.history": "历史记录", "alerts.active": "活动",
		"alerts.acknowledge": "确认", "alerts.resolve": "解决",
		"cases.heading": "警报案例", "cases.open": "未解决", "cases.resolved": "已解决", "cases.all": "全部",
		"settings.notifications": "通知", "settings.daily_summary": "每日摘要邮件",
		"settings.sso": "单点登录（OpenID Connect）", "settings.psa": "PSA 工单 Webhook",
		"settings.confidential": "机密处理模式", "settings.api_keys": "API 密钥",
		"settings.version": "Duplicati 版本通道", "run.no_runs": "此视图没有匹配的备份运行。",
		"jobs.heading": "备份运行",
	},
}
