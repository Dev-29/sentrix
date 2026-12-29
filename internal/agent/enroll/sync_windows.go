package enroll

// syncDir does nothing: Windows can't flush a directory.
func syncDir(string) error { return nil }
