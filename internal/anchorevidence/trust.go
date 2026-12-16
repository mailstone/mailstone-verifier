package anchorevidence

import (
	"fmt"
	"sort"

	"github.com/stellar/go-stellar-sdk/xdr"
)

// Organization is a Stellar validator operator and the public keys of its
// validators.
type Organization struct {
	Name       string
	Validators []string
}

// Epoch is the set of organizations whose validators formed the top tier of
// a network from a given ledger on, with the number of organizations that
// had to agree. Thresholds are the ones the network itself applied at the
// time (quorum set published in the history archive).
type Epoch struct {
	FromLedger    uint32
	Threshold     int
	Organizations []string
}

// TrustList is the verifier's own list of validators. It never comes from
// the document being verified.
type TrustList struct {
	Organizations []Organization
	Epochs        []Epoch // sorted by FromLedger, first one starts at 0
}

// EpochAt returns the epoch that applies to a ledger.
func (t *TrustList) EpochAt(ledger uint32) Epoch {
	i := sort.Search(len(t.Epochs), func(i int) bool { return t.Epochs[i].FromLedger > ledger })
	if i == 0 {
		return Epoch{}
	}
	return t.Epochs[i-1]
}

// organizationOf maps a validator key to its organization.
func (t *TrustList) organizationOf(key string) (string, bool) {
	for _, o := range t.Organizations {
		for _, v := range o.Validators {
			if v == key {
				return o.Name, true
			}
		}
	}
	return "", false
}

// drift compares the quorum sets validators published for a ledger with
// the epoch the list holds for it: same organizations, same threshold, no
// validator the list does not know. It returns the first difference, or
// an empty string. While the top tier is changing, validators switch one
// after the other and several quorum sets coexist: any of them differing
// is reported.
func (t *TrustList) drift(epoch Epoch, sets []xdr.ScpQuorumSet) string {
	want := map[string]bool{}
	for _, o := range epoch.Organizations {
		want[o] = true
	}
	for i := range sets {
		q := &sets[i]
		got := map[string]bool{}
		keys := append([]xdr.NodeId(nil), q.Validators...)
		for j := range q.InnerSets {
			keys = append(keys, q.InnerSets[j].Validators...)
		}
		for _, k := range keys {
			address := xdr.AccountId(k).Address()
			org, ok := t.organizationOf(address)
			if !ok {
				return "a published quorum set names validator " + address + ", absent from the built-in list"
			}
			got[org] = true
		}
		for o := range got {
			if !want[o] {
				return "a published quorum set names " + o + ", not in the built-in list for this ledger"
			}
		}
		for _, o := range epoch.Organizations {
			if !got[o] {
				return "a published quorum set no longer names " + o
			}
		}
		if int(q.Threshold) != epoch.Threshold {
			return fmt.Sprintf("a published quorum set requires %d organizations, the built-in list %d", q.Threshold, epoch.Threshold)
		}
	}
	return ""
}

// DefaultTrust returns the built-in list for a network, or nil when the
// network is unknown.
func DefaultTrust(network string) *TrustList {
	switch network {
	case NetworkPublic:
		return publicTrust
	case NetworkTestnet:
		return testnetTrust
	}
	return nil
}

// Public network, top tier read from the SDF history archive
// (core_live_001) on 2026-12-15, from ledger 62 319 687 (first MailStone
// anchor) to 66 012 533. Each change of the published quorum set opens an
// epoch at the first ledger of the checkpoint where it appears. Update this
// list with every release of the verifier.
var publicTrust = &TrustList{
	Organizations: []Organization{
		{"Stellar Development Foundation", []string{
			"GABMKJM6I25XI4K7U6XWMULOUQIQ27BCTMLS6BYYSOWKTBUXVRJSXHYQ",
			"GCGB2S2KGYARPVIA37HYZXVRM2YZUEXA6S33ZU5BUDC6THSB62LZSTYH",
			"GCM6QMP3DLRPTAZW2UZPCPX2LF3SXWXKPMP3GKFZBDSF3QZGV2G5QSTK",
		}},
		{"Blockdaemon Inc.", []string{
			"GAAV2GCVFLNN522ORUYFV33E76VPC22E72S75AQ6MBR5V45Z5DWVPWEU",
			"GAVXB7SBJRYHSG6KSQHY74N7JAFRL4PFVZCNWW2ARI6ZEKNBJSMSKW7C",
			"GAYXZ4PZ7P6QOX7EBHPIZXNWY4KCOBYWJCA4WKWRKC7XIUS3UJPT6EZ4",
		}},
		{"Franklin Templeton", []string{
			"GA7DV63PBUUWNUFAF4GAZVXU2OZMYRATDLKTC7VTCG7AU4XUPN5VRX4A",
			"GARYGQ5F2IJEBCZJCBNPWNWVDOFK7IBOHLJKKSG2TMHDQKEEC6P4PE4V",
			"GCMSM2VFZGRPTZKPH5OABHGH4F3AVS6XTNJXDGCZ3MKCOSUBH3FL6DOB",
		}},
		{"LOBSTR", []string{
			"GA5STBMV6QDXFDGD62MEHLLHZTPDI77U3PFOD2SELU5RJDHQWBR5NNK7",
			"GCB2VSADESRV2DDTIVTFLBDI562K6KE3KMKILBHUHUWFXCUBHGQDI7VL",
			"GCFONE23AB7Y6C5YZOMKUKGETPIAJA4QOYLS5VNS4JHBGKRZCPYHDLW7",
		}},
		{"Creit Technologies LLP", []string{
			"GBF7QOLFPTHUEDUPTT4ZTULDTA3QXDIO75JHKJN2IYD7YGQLYUTR75BT",
			"GBPLJDBFZO2H7QQH7YFCH3HFT6EMC42Z2DNJ2QFROCKETAPY54V4DCZD",
			"GDDANSYOYSY5EPSFHBRPCLX6XMHPPLIMHVIDXG6IPQLVVLRI2BN4HMH3",
		}},
		{"Public Node", []string{
			"GBLJNN3AVZZPG2FYAYTYQKECNWTQYYUUY2KVFN2OUKZKBULXIXBZ4FCT",
			"GCIXVKNFPKWVMKJKVK2V4NK7D4TC6W3BUMXSIJ365QUAXWBRPPJXIR2Z",
			"GCVJ4Z6TI6Z2SOGENSPXDQ2U4RKH3CNQKYUHNSSPYFPNWTLGS6EBH7I2",
		}},
		{"SatoshiPay", []string{
			"GAK6Z5UVGUVSEK6PEOCAYJISTT5EJBB34PN3NOLEQG2SUKXRVV2F6HZY",
			"GBJQUIXUO4XSNPAUT6ODLZUJRV2NPXYASKUBY4G5MYP3M47PCVI55MNT",
			"GC5SXLNAM3C4NMGK2PXK4R34B5GNZ47FYQ24ZIBFDFOCU6D4KBN4POAE",
		}},
		{"OBSRVR", []string{
			"GA2PU4UGMLSFUXGZATHPTDXXX7FOHBAQC57RSJCQUN72WFKTD6CEPQSF",
			"GACM6GIRMLXBBZIYJXBDTAEYZ2GJP3JJP5G5K4WDPBS6QFHPJNK6S2FB",
			"GDRCZ4IPJR7V3HK4GR45CRTE72SDAOZUF2TDBQ5E5IGWC4KM5TSKU2LS",
		}},
		{"Range", []string{
			"GA3NWOLWTIFBYUNDXNE3E7TZSYNQQCKLHZQZFV7KSK7XPDU2ESVGISKT",
			"GA5MQHKWKZF24MWTDXVJE6UYI5QVBYFIVUP24RWYAXQIT5AIMZ6TMUXC",
			"GCSXADVBPPKIDUW6FDJZR25IX4ZA7B7YH63U2AZK7LVHSMLFGCKDBTBI",
		}},
		{"MoneyGram", []string{
			"GAVEOQE4O53I7OLY43HIUVKLLMALHSCNPVBKXB46FBDVRTDXRBIPHTFP",
			"GAW3OEQRVXR3XFVLTUPZMLDQHKUSXECDCJYCR3MEAATC2QJ2ELLPXORD",
			"GBPBEOYMDXXBP2IG7LDM64YMLVTU3G567HWOKMMDOOCFFDFKAFVRDYM7",
		}},
		{"Figure Certificate Company", []string{
			"GB3BMQGHJDJ3H2HJATFSXMHMZVXXJT5QCOQDGO3JHH6EISLY3J44CMZK",
			"GBRMVYACW2T5MVFKZPAJF6PE5KLLRMLYPSPTRJ4SHAIDRSVXYMQNGWB4",
			"GDSQ7BEI6NCDHDOPABHTFDDOXCUVN4Z5MGYYMBVYW3G5CNHQMQM2RPE5",
		}},
	},
	Epochs: []Epoch{
		{0, 5, []string{
			"Stellar Development Foundation", "Blockdaemon Inc.", "Franklin Templeton", "LOBSTR",
			"Creit Technologies LLP", "Public Node", "SatoshiPay",
		}},
		{63486400, 5, []string{
			"Stellar Development Foundation", "Blockdaemon Inc.", "Franklin Templeton", "LOBSTR",
			"Creit Technologies LLP", "Public Node", "OBSRVR",
		}},
		{64154432, 6, []string{
			"Stellar Development Foundation", "Blockdaemon Inc.", "Franklin Templeton", "LOBSTR",
			"Creit Technologies LLP", "Public Node", "OBSRVR", "Range",
		}},
		{64160768, 7, []string{
			"Stellar Development Foundation", "Blockdaemon Inc.", "Franklin Templeton", "LOBSTR",
			"Creit Technologies LLP", "Public Node", "OBSRVR", "Range", "MoneyGram",
			"Figure Certificate Company",
		}},
	},
}

// Test network: three validators run by one organization, two of which
// must agree. Each validator counts as its own entry so the same rule
// (a threshold of entries) applies. The test network offers no
// independence between validators; it only serves non-production
// environments.
var testnetTrust = &TrustList{
	Organizations: []Organization{
		{"SDF testnet 1", []string{"GDKXE2OZMJIPOSLNA6N6F2BVCI3O777I2OOC4BV7VOYUEHYX7RTRYA7Y"}},
		{"SDF testnet 2", []string{"GCUCJTIYXSOXKBSNFGNFWW5MUQ54HKRPGJUTQFJ5RQXZXNOLNXYDHRAP"}},
		{"SDF testnet 3", []string{"GC2V2EFSXN6SQTWVYA5EPJPBWWIMSD2XQNKUOHGEKB535AQE2I6IXV2Z"}},
	},
	Epochs: []Epoch{
		{0, 2, []string{"SDF testnet 1", "SDF testnet 2", "SDF testnet 3"}},
	},
}
