package config

// Only an explicitly selected, usable remote source requires a refresh job.
func FeedRefreshSelected(c *Config) bool {
	return c != nil && feedRefreshSelection(c.InstallProfile, c.ListChoice, c.LANMode)
}

func feedRefreshSelection(_ string, list string, lan bool) bool {
	return !lan && (list == ThreatListStandard || list == ThreatListCustom)
}
