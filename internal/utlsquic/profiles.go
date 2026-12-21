package utlsquic

// Имена профилей общие для обеих сборок. Сами записи встраиваются только с тегом utls.
const (
	ParrotChrome156         = "chrome-156"
	ParrotFirefox153        = "firefox-153"
	ParrotChrome153         = "chrome-153"
	ParrotFirefox146        = "firefox-146"
	ParrotChrome115         = "chrome-115"
	ParrotChrome115IPv6     = "chrome-115-ipv6"
	ParrotFirefox116        = "firefox-116"
	ParrotChrome115NoGREASE = "chrome-115-no-grease"
)

// DefaultParrot используется при прямом вызове Dial без явного профиля.
const DefaultParrot = ParrotChrome156

// DefaultPool используется клиентом uTLS, если пользователь не задал свой профиль.
var DefaultPool = []string{DefaultParrot, ParrotFirefox153}
