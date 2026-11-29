package otad

import (
	"os"
	"strconv"
)

func sixDownloadProgress(path string, expected int64) ProgressFunc {
	last := -1
	return func(done, total int64) {
		if total <= 0 {
			total = expected
		}
		if total <= 0 || done < 0 {
			return
		}
		percent := 99
		if done < total {
			percent = min(99, int(float64(done)/float64(total)*100))
		}
		if percent == last {
			return
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(strconv.Itoa(percent)+"\n"), 0o644); err != nil {
			return
		}
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			return
		}
		last = percent
	}
}
