package buildinfo

import "fmt"

var Version, Revision, Created = "dev", "unknown", "unknown"

func Text() string {
	return fmt.Sprintf("warp-mihomo %s\nrevision %s\nbuilt %s\n", Version, Revision, Created)
}
