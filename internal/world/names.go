package world

// All names are invented. Names and trades are combined to customers. Everybody
// can read these here, so a real installation brings its own in the world file.
var defaultNames = []string{
	"Ardenbruck", "Belmora", "Cavoria", "Dornhagen", "Eschwald", "Falkmoor", "Gerlunde", "Halvenau",
	"Irmenstedt", "Jorvika", "Kelmbach", "Lindovar", "Morvendal", "Nethersen", "Ostermoor", "Pelvaro",
	"Querlingen", "Rothweil", "Silvanor", "Tarnbeck", "Ulmerode", "Varnholt", "Wendelau", "Ysperlo",
	"Zellhorst", "Amberlohe", "Brunovik", "Corvenna", "Drosselau", "Elvershus", "Fennigor", "Grauvelt",
	"Hestrund", "Ivarsholm", "Jasmunda", "Korbelin", "Lauterfeen", "Mirabrunn", "Nordelan", "Orlavik",
}

var defaultTrades = []string{
	"Logistik", "Pharma", "Energie", "Versand", "Textil", "Mobil", "Optik", "Foods", "Reisen", "Technik", "Medien",
}

type template struct {
	name, image, tag string
	port             int
	custom           bool // written by the provider or the customer, not off the shelf
	needsDB          bool
}

var customApps = []template{
	{name: "webshop", image: "shop/storefront", port: 8080, custom: true, needsDB: true},
	{name: "order-api", image: "shop/order-api", port: 8080, custom: true, needsDB: true},
	{name: "customer-portal", image: "portal/web", port: 3000, custom: true, needsDB: true},
	{name: "erp-connector", image: "integration/erp-connector", port: 8080, custom: true, needsDB: true},
	{name: "invoice-worker", image: "billing/invoice-worker", port: 9000, custom: true, needsDB: true},
	{name: "document-store", image: "docs/store", port: 8080, custom: true, needsDB: true},
	{name: "stock-sync", image: "integration/stock-sync", port: 8080, custom: true},
	{name: "booking-engine", image: "booking/engine", port: 8080, custom: true, needsDB: true},
	{name: "reporting", image: "bi/reporting", port: 8088, custom: true, needsDB: true},
}

var platformApps = []template{
	{name: "ingress-nginx", image: "registry.k8s.io/ingress-nginx/controller", tag: "v1.12.4", port: 443},
	{name: "cert-manager", image: "quay.io/jetstack/cert-manager-controller", tag: "v1.17.2", port: 9402},
	{name: "backup-agent", image: "platform/backup-agent", port: 8080, custom: true},
}
