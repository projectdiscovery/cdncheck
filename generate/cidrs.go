package generate

// appendUniqueCIDRs merges cidrs into existing, preserving order and
// dropping duplicates already present in either slice.
func appendUniqueCIDRs(existing, cidrs []string) []string {
	if len(cidrs) == 0 {
		return existing
	}
	seen := make(map[string]struct{}, len(existing)+len(cidrs))
	for _, cidr := range existing {
		seen[cidr] = struct{}{}
	}
	out := append([]string(nil), existing...)
	for _, cidr := range cidrs {
		if _, ok := seen[cidr]; ok {
			continue
		}
		seen[cidr] = struct{}{}
		out = append(out, cidr)
	}
	return out
}

// keepPreviousCIDRs adds the previous ranges of the given providers to data. A
// provider without previous ranges is left as it is.
func keepPreviousCIDRs(data, previous map[string][]string, providers []string) {
	for _, provider := range providers {
		if cidrs := previous[provider]; len(cidrs) > 0 {
			data[provider] = appendUniqueCIDRs(data[provider], cidrs)
		}
	}
}
