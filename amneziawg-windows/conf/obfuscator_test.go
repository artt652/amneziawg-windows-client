package conf

import (
	"strings"
	"testing"
)

const testIface = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.6.13.4/32\n"
const testPeer = "\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.5:17379\n"

// Same shape as the second QR code of WireGuard Obfuscator Easy.
const testObfsMain = "[main]\nsource-lport = 13255\ntarget = 91.1.2.3:17379\nkey = jnD1j4zRQjv9\nmasking = STUN\nverbose = INFO\n"

func TestObfuscatorKeysRoundTrip(t *testing.T) {
	c, err := FromWgQuick(testIface+"ObfuscatorKey = jnD1j4zRQjv9Unsh7xZfZVTZ\nObfuscatorMasking = stun\nObfuscatorMaxDummy = 0\n"+testPeer, "test")
	if err != nil {
		t.Fatal(err)
	}
	i := c.Interface
	if i.ObfuscatorKey != "jnD1j4zRQjv9Unsh7xZfZVTZ" || i.ObfuscatorMasking != "STUN" || i.ObfuscatorMaxDummy != "0" {
		t.Fatalf("parsed %+v", i)
	}
	q := c.ToWgQuick()
	for _, want := range []string{"ObfuscatorKey = jnD1j4zRQjv9Unsh7xZfZVTZ\n", "ObfuscatorMasking = STUN\n", "ObfuscatorMaxDummy = 0\n"} {
		if !strings.Contains(q, want) {
			t.Errorf("wg-quick output lacks %q", want)
		}
	}
	back, err := FromWgQuick(q, "test")
	if err != nil || back.Interface.ObfuscatorKey != i.ObfuscatorKey {
		t.Fatalf("round trip: %v", err)
	}
	u, _ := c.ToUAPI()
	for _, want := range []string{"obfuscator_key=jnD1j4zRQjv9Unsh7xZfZVTZ\n", "obfuscator_masking=STUN\n", "obfuscator_max_dummy=0\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("UAPI output lacks %q", want)
		}
	}
}

func TestNoObfuscatorKeysWithoutKey(t *testing.T) {
	c, err := FromWgQuick(testIface+testPeer, "test")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := c.ToUAPI()
	if strings.Contains(u, "obfuscator_") || strings.Contains(c.ToWgQuick(), "Obfuscator") {
		t.Fatal("obfuscator keys written for a plain tunnel")
	}
}

func TestNeutralAwgValuesAllowed(t *testing.T) {
	_, err := FromWgQuick(testIface+"Jc = 0\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nObfuscatorKey = abc\n"+testPeer, "test")
	if err != nil {
		t.Fatal(err)
	}
}

func TestAwgObfuscationConflicts(t *testing.T) {
	for _, awg := range []string{"Jc = 4", "S1 = 30", "H1 = 1811016522", "I1 = <b 0x01>"} {
		if _, err := FromWgQuick(testIface+awg+"\nObfuscatorKey = abc\n"+testPeer, "test"); err == nil {
			t.Errorf("expected a conflict with %q", awg)
		}
	}
}

func TestRejectsBadObfuscatorValues(t *testing.T) {
	for _, bad := range []string{"ObfuscatorMasking = QUIC", "ObfuscatorMaxDummy = 2000", "ObfuscatorMaxDummy = x"} {
		if _, err := FromWgQuick(testIface+"ObfuscatorKey = abc\n"+bad+"\n"+testPeer, "test"); err == nil {
			t.Errorf("expected failure for %q", bad)
		}
	}
}

func TestMergesObfuscatorSection(t *testing.T) {
	wg := testIface + "\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:13255\n"
	for _, text := range []string{wg + "\n" + testObfsMain, testObfsMain + "\n" + wg} {
		c, err := FromWgQuick(text, "test")
		if err != nil {
			t.Fatal(err)
		}
		if c.Interface.ObfuscatorKey != "jnD1j4zRQjv9" || c.Interface.ObfuscatorMasking != "STUN" {
			t.Fatalf("obfuscator not merged: %+v", c.Interface)
		}
		if ep := c.Peers[0].Endpoint.String(); ep != "91.1.2.3:17379" {
			t.Fatalf("endpoint %s", ep)
		}
	}
}

func TestKeepsRemoteEndpoint(t *testing.T) {
	c, err := FromWgQuick(testIface+testPeer+"\n"+testObfsMain, "test")
	if err != nil {
		t.Fatal(err)
	}
	if c.Interface.ObfuscatorKey != "jnD1j4zRQjv9" || c.Peers[0].Endpoint.String() != "203.0.113.5:17379" {
		t.Fatalf("got %+v %s", c.Interface, c.Peers[0].Endpoint.String())
	}
}

func TestUnknownSectionStillFails(t *testing.T) {
	if _, err := FromWgQuick(testIface+testPeer+"[Foo]\nbar = 1\n", "test"); err == nil {
		t.Fatal("unknown section must fail")
	}
}

func TestBareObfuscatorConfigIsNotATunnel(t *testing.T) {
	if _, err := FromWgQuick(testObfsMain, "test"); err == nil {
		t.Fatal("a bare obfuscator config is not a tunnel")
	}
}

func TestFromUAPIKeepsObfuscator(t *testing.T) {
	existing, err := FromWgQuick(testIface+"ObfuscatorKey = abc\nObfuscatorMasking = STUN\n"+testPeer, "test")
	if err != nil {
		t.Fatal(err)
	}
	got, err := FromUAPI(strings.NewReader("private_key=0000000000000000000000000000000000000000000000000000000000000000\nerrno=0\n\n"), existing)
	if err != nil {
		t.Fatal(err)
	}
	if got.Interface.ObfuscatorKey != "abc" || got.Interface.ObfuscatorMasking != "STUN" {
		t.Fatalf("lost obfuscator settings: %+v", got.Interface)
	}
}
