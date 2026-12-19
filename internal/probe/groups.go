package probe

// Kind says what a key exchange group protects against.
type Kind string

const (
	// Classical groups (ECDH, finite-field DH) are broken by a quantum computer.
	Classical Kind = "classical"
	// Hybrid groups combine a classical exchange with ML-KEM: the session is
	// safe while either half holds.
	Hybrid Kind = "hybrid"
	// PurePQ groups are ML-KEM alone.
	PurePQ Kind = "pure-pq"
	// Obsolete groups are the pre-standard Kyber drafts. Current clients don't
	// offer them, so a server that only has these is not ready.
	Obsolete Kind = "obsolete"
)

// Group is a TLS named group, as registered in the IANA "TLS Supported Groups"
// registry.
type Group struct {
	ID   uint16 `json:"id"`
	Name string `json:"name"`
	Kind Kind   `json:"kind"`
}

// PostQuantum reports whether negotiating g protects the session against a
// quantum computer.
func (g Group) PostQuantum() bool { return g.Kind == Hybrid || g.Kind == PurePQ }

// Groups are the groups a scan probes, post-quantum first. Values and names are
// from https://www.iana.org/assignments/tls-parameters (read 2026-12-19). To
// probe another group, add a row: the prober needs no code for it.
var Groups = []Group{
	{0x11EC, "X25519MLKEM768", Hybrid},
	{0x11EB, "SecP256r1MLKEM768", Hybrid},
	{0x11ED, "SecP384r1MLKEM1024", Hybrid},
	{0x11EE, "curveSM2MLKEM768", Hybrid},
	{0x0200, "MLKEM512", PurePQ},
	{0x0201, "MLKEM768", PurePQ},
	{0x0202, "MLKEM1024", PurePQ},
	{0x6399, "X25519Kyber768Draft00", Obsolete},
	{0x639A, "SecP256r1Kyber768Draft00", Obsolete},
	{0x001D, "x25519", Classical},
	{0x0017, "secp256r1", Classical},
	{0x0018, "secp384r1", Classical},
	{0x0019, "secp521r1", Classical},
	{0x001E, "x448", Classical},
	{0x0100, "ffdhe2048", Classical},
	{0x0101, "ffdhe3072", Classical},
}

// LookupGroup returns the group with the given id. An id that is not in Groups
// comes back with an empty name and kind.
func LookupGroup(id uint16) Group {
	for _, g := range Groups {
		if g.ID == id {
			return g
		}
	}
	return Group{ID: id}
}
