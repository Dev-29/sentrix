package api

// routes lists everything that the API can do and who may do it. There is no other
// place where a route gets its access, and a test checks each one with every role.
var routes = []route{
	{"POST /api/login", public, "login", (*api).login},
	{"POST /api/logout", signedIn, "logout", (*api).logout},
	{"GET /api/session", signedIn, "", (*api).session},
	{"POST /api/account/password", signedIn, "account.password", (*api).changePassword},
	{"POST /api/account/codes", signedIn, "account.codes.start", (*api).startCodes},
	{"POST /api/account/codes/confirm", signedIn, "account.codes.confirm", (*api).confirmCodes},

	{"GET /api/account/activity", viewer, "", (*api).ownEntries},

	{"GET /api/status", viewer, "", (*api).status},
	{"GET /api/overview", viewer, "", (*api).overview},
	{"GET /api/activity", viewer, "", (*api).activity},

	{"GET /api/alerts", viewer, "", (*api).listAlerts},
	{"GET /api/alerts/{id}", viewer, "", (*api).showAlert},
	{"GET /api/alerts/{id}/events", viewer, "", (*api).showEvidence},
	{"POST /api/alerts/{id}/investigate", analyst, "alert.investigate", (*api).investigateAlert},
	{"POST /api/alerts/{id}/close", analyst, "alert.close", (*api).closeAlert},
	{"POST /api/alerts/{id}/notes", analyst, "alert.note", (*api).addNote},

	{"GET /api/fields", viewer, "", (*api).listFields},
	{"POST /api/search", viewer, "search", (*api).search},
	{"POST /api/search/csv", viewer, "search.export", (*api).exportEvents},
	{"GET /api/events/{id}", viewer, "", (*api).showEvent},

	{"GET /api/rules", viewer, "", (*api).listRules},
	{"GET /api/rules/{id}", viewer, "", (*api).showRule},
	{"POST /api/rules", admin, "rule.save", (*api).saveRule},
	{"POST /api/rules/{id}/enable", admin, "rule.enable", (*api).enableRule},
	{"POST /api/rules/{id}/disable", admin, "rule.disable", (*api).disableRule},
	{"POST /api/suppressions", analyst, "suppression.add", (*api).addSuppression},
	{"POST /api/suppressions/{id}/end", analyst, "suppression.end", (*api).endSuppression},

	{"GET /api/agents", viewer, "", (*api).listAgents},
	{"POST /api/agents/tokens", admin, "agent.token", (*api).createToken},
	{"POST /api/agents/package", admin, "agent.package", (*api).agentPackage},
	{"POST /api/agents/{id}/revoke", admin, "agent.revoke", (*api).revokeAgent},

	{"GET /api/health", viewer, "", (*api).health},

	{"GET /api/users", admin, "", (*api).listUsers},
	{"POST /api/users", admin, "user.create", (*api).createUser},
	{"POST /api/users/{name}/role", admin, "user.role", (*api).setRole},
	{"POST /api/users/{name}/disable", admin, "user.disable", (*api).disableUser},
	{"POST /api/users/{name}/enable", admin, "user.enable", (*api).enableUser},
	{"POST /api/users/{name}/reset", admin, "user.reset", (*api).resetUser},
	{"GET /api/audit", admin, "", (*api).listAudit},
}
