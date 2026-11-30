package main

import (
	"testing"
	"time"
)

func TestSMTPObserverSTARTTLSFragmented(t *testing.T) {
	o := &smtpObserver{method: MethodJA3}
	o.server([]byte("220 mx.example\r\n"))
	o.client([]byte("EHLO sender.example\r\nSTART"))
	o.client([]byte("TLS\r\n"))
	o.server([]byte("250-mx.example\r\n250 STARTTLS\r\n220 2.0.0 Ready\r\n"))
	if !o.tlsArmed {
		t.Fatal("STARTTLS was not armed")
	}
	hello := captureClientHello(t)
	for _, b := range hello {
		o.client([]byte{b})
	}
	if !o.fingerprinted {
		t.Fatal("fragmented ClientHello was not fingerprinted")
	}
}

func TestSMTPObserverDoesNotParseDATAAsSTARTTLS(t *testing.T) {
	o := &smtpObserver{method: MethodJA3}
	o.server([]byte("220 mx.example\r\n"))
	o.client([]byte("DATA\r\n"))
	o.server([]byte("354 End data\r\n"))
	o.client([]byte("Subject: test\r\n\r\nSTARTTLS\r\n.\r\n"))
	o.server([]byte("250 queued\r\n"))
	if o.tlsArmed {
		t.Fatal("STARTTLS in DATA body armed observer")
	}
	o.client([]byte("STARTTLS\r\n"))
	o.server([]byte("220 ready\r\n"))
	if !o.tlsArmed {
		t.Fatal("command after DATA was misaligned")
	}
}

func TestSMTPObserverRefusalDoesNotArm(t *testing.T) {
	o := &smtpObserver{method: MethodJA3}
	o.server([]byte("220 mx.example\r\n"))
	o.client([]byte("STARTTLS\r\n"))
	o.server([]byte("454 TLS unavailable\r\n"))
	if o.tlsArmed {
		t.Fatal("refused STARTTLS armed observer")
	}
}

func TestClientHelloFromBytesReassemblesRecords(t *testing.T) {
	hello := captureClientHello(t)
	fragmented := fragmentHandshake(hello, 2)
	for i := range fragmented {
		p, ok, err := clientHelloFromBytes(fragmented[:i+1])
		if err != nil {
			t.Fatal(err)
		}
		if ok && len(p) == 0 {
			t.Fatal("complete result was empty")
		}
	}
	p, ok, err := clientHelloFromBytes(fragmented)
	if err != nil || !ok {
		t.Fatalf("complete=%t err=%v", ok, err)
	}
	if _, _, err := extractTLSMetadata(p, MethodJA4); err != nil {
		t.Fatal(err)
	}
	_ = time.Second
}

func TestSMTPObserverFingerprintsPipelinedClientHello(t *testing.T) {
	hello := captureClientHello(t)
	for name, send := range map[string]func(o *smtpObserver){
		"same segment":    func(o *smtpObserver) { o.client(append([]byte("STARTTLS\r\n"), hello...)) },
		"separate writes": func(o *smtpObserver) { o.client([]byte("STARTTLS\r\n")); o.client(hello[:7]); o.client(hello[7:]) },
	} {
		o := &smtpObserver{method: MethodJA4}
		o.server([]byte("220 mx.example\r\n"))
		send(o)
		if o.fingerprinted {
			t.Fatalf("%s: fingerprinted before STARTTLS was accepted", name)
		}
		o.server([]byte("220 2.0.0 Ready\r\n"))
		if got := o.state(); got != "fingerprinted" {
			t.Fatalf("%s: state = %q", name, got)
		}
	}
}

func TestSMTPObserverRefusedSTARTTLSReplaysHeldBytes(t *testing.T) {
	o := &smtpObserver{method: MethodJA4}
	o.server([]byte("220 mx.example\r\n"))
	o.client([]byte("STARTTLS\r\nNOOP\r\nSTARTTLS\r\n"))
	o.server([]byte("454 TLS unavailable\r\n250 OK\r\n220 Ready\r\n"))
	o.client(captureClientHello(t))
	if got := o.state(); got != "fingerprinted" {
		t.Fatalf("state = %q", got)
	}
	if got := o.behaviorSnapshot().VerbShape; got != "STARTTLS>NOOP>STARTTLS" {
		t.Fatalf("verb shape = %q", got)
	}

	o = &smtpObserver{method: MethodJA4}
	o.server([]byte("220 mx.example\r\n"))
	o.client(append([]byte("STARTTLS\r\n"), captureClientHello(t)...))
	o.server([]byte("454 TLS unavailable\r\n"))
	if got := o.state(); got != "premature_tls" {
		t.Fatalf("handshake after refusal: state = %q", got)
	}
}

func TestSMTPObserverPregreetWithoutBannerStaysAligned(t *testing.T) {
	o := &smtpObserver{method: MethodJA4}
	o.server([]byte("220-mx.example ESMTP\r\n"))
	o.client([]byte("EHLO sender.example\r\n"))
	// No final greeting line: the server answers the early EHLO directly.
	o.server([]byte("250-mx.example\r\n250 STARTTLS\r\n"))
	o.client(append([]byte("STARTTLS\r\n"), captureClientHello(t)...))
	o.server([]byte("220 2.0.0 Ready to start TLS\r\n"))
	if got := o.state(); got != "fingerprinted" {
		t.Fatalf("state = %q", got)
	}
}
