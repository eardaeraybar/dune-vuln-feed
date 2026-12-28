package search

import "testing"

func TestProductKeys(t *testing.T) {
	keys := ProductKeys([]string{"microsoft", "Microsoft Corporation"}, []string{"exchange_server", "Microsoft Exchange Server 2019 CU14", "pan-os"})
	for _, want := range []string{"Exchange", "exchange server", "exchange_server", "ExchangeServer", "Microsoft Exchange", "microsoft exchange server 2019", "PAN-OS", "panos"} {
		if !keys[NameKey(want)] {
			t.Errorf("%q should match", want)
		}
	}
	for _, not := range []string{"server", "exch", "microsoft", "2019", "os", "microsoftcorporation"} {
		if keys[NameKey(not)] {
			t.Errorf("%q should not match", not)
		}
	}
}
