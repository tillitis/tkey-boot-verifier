module tkey-mgt

go 1.24.1

replace github.com/tillitis/tkeyclient => ../tkeyclient

require (
	github.com/tillitis/tkey-sign-cli v1.1.2-0.20261126124405-ba63999c8a31
	github.com/tillitis/tkeyclient v1.4.0
	golang.org/x/crypto v0.40.0
)

require (
	github.com/ccoveille/go-safecast/v2 v2.0.0 // indirect
	github.com/creack/goselect v0.1.2 // indirect
	go.bug.st/serial v1.6.2 // indirect
	golang.org/x/sys v0.34.0 // indirect
)
