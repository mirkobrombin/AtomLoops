package defaults

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

var Directories = []string{"/usr/share/atomloops", "/etc/atomloops"}
var CommandLine = "/proc/cmdline"

type Result struct {
	Arguments []string
	Skip      bool
}

func For(program, command, arch string) (Result, error) {
	var result Result
	cmdline := ""
	if data, err := os.ReadFile(CommandLine); err == nil {
		cmdline = " " + strings.Join(strings.Fields(string(data)), " ") + " "
	}
	for _, dir := range Directories {
		file, err := os.Open(filepath.Join(dir, program+".args"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return Result{}, err
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
				continue
			}
			if fields[0] == "skip-on-cmdline" {
				if skips(fields[1:], command, cmdline) {
					result.Skip = true
				}
				continue
			}
			if !applies(fields[0], command, arch) {
				continue
			}
			for _, field := range fields[1:] {
				result.Arguments = append(result.Arguments, expand(field))
			}
		}
		err = scanner.Err()
		file.Close()
		if err != nil {
			return Result{}, err
		}
	}
	return result, nil
}

func listed(list, command string) bool {
	for _, name := range strings.Split(list, ",") {
		if name == "*" || name == command {
			return true
		}
	}
	return false
}

func applies(selector, command, arch string) bool {
	commands, wanted, scoped := strings.Cut(selector, "@")
	if scoped && wanted != arch {
		return false
	}
	return listed(commands, command)
}

func skips(fields []string, command, cmdline string) bool {
	if len(fields) == 0 || !strings.Contains(cmdline, " "+fields[0]+" ") {
		return false
	}
	if len(fields) >= 3 && fields[1] == "except" && listed(fields[2], command) {
		return false
	}
	return true
}

func expand(field string) string {
	if !strings.HasPrefix(field, "@/") {
		return field
	}
	data, err := os.ReadFile(field[1:])
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(string(data), "\n")
	return strings.TrimSpace(line)
}
