// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

import (
	"debug/dwarf"
	"debug/elf"
	"debug/gosym"
	"fmt"
	"sync"

	"go.opentelemetry.io/obi/internal/goabi"
	"go.opentelemetry.io/obi/internal/goversion"
	"go.opentelemetry.io/obi/pkg/internal/procs"
)

// Inspector shares parsed metadata during one executable inspection. It is not
// safe for concurrent use and must not be retained with the resulting Offsets.
// The caller owns the ELF file and must keep it open until inspection finishes.
type Inspector struct {
	file      *elf.File
	image     []byte
	symbols   func() ([]elf.Symbol, error)
	dwarf     func() (*dwarf.Data, error)
	goSymbols func() (*gosym.Table, error)
	abis      map[goversion.Version]abiResult
}

type abiResult struct {
	abi goabi.ABI
	err error
}

func NewInspector(file *elf.File) *Inspector {
	i := &Inspector{file: file}
	i.symbols = sync.OnceValues(i.readSymbols)
	i.dwarf = typeDWARFLoader(file)
	i.goSymbols = sync.OnceValues(i.findGoSymbolTable)
	return i
}

func NewMappedInspector(file *elf.File, image []byte) *Inspector {
	i := NewInspector(file)
	i.image = image
	return i
}

func (i *Inspector) sectionData(s *elf.Section) ([]byte, error) {
	end := s.Offset + s.FileSize
	if s.Flags&elf.SHF_COMPRESSED == 0 && s.Type != elf.SHT_NOBITS && end >= s.Offset && end <= uint64(len(i.image)) {
		return i.image[s.Offset:end:end], nil
	}
	return s.Data()
}

// HasGoTLS checks for both TLS read and write functions, sharing metadata with
// subsequent offset inspection, including the runtime table in stripped binaries.
func (i *Inspector) HasGoTLS() (bool, error) {
	names := []string{"crypto/tls.(*Conn).Read", "crypto/tls.(*Conn).Write"}
	symbols, err := i.symbols()
	if err == nil {
		found := make(map[string]bool, len(names))
		for _, symbol := range symbols {
			for _, name := range names {
				if symbol.Name == name {
					found[name] = true
				}
			}
		}
		for _, name := range names {
			if !found[name] {
				return false, nil
			}
		}
		return true, nil
	}
	if i.file.Section(".gopclntab") == nil && i.file.Section(".data.rel.ro.gopclntab") == nil {
		return false, nil
	}
	table, err := i.goSymbols()
	if err != nil {
		return false, err
	}
	for _, name := range names {
		if table.LookupFunc(name) == nil {
			return false, nil
		}
	}
	return true, nil
}

func (i *Inspector) readSymbols() ([]elf.Symbol, error) {
	return procs.SymbolsMatching(i.file, elf.SHT_SYMTAB, func(name string) bool {
		return name == "runtime.firstmoduledata" || isITabEntry(name) ||
			name == "crypto/tls.(*Conn).Read" || name == "crypto/tls.(*Conn).Write"
	})
}

var typeDWARFExtraSections = []string{".debug_addr", ".debug_line_str", ".debug_str_offsets"}

func typeDWARFLoader(f *elf.File) func() (*dwarf.Data, error) {
	return sync.OnceValues(func() (*dwarf.Data, error) { return typeDWARF(f) })
}

func typeDWARF(f *elf.File) (*dwarf.Data, error) {
	if f.Type == elf.ET_REL || f.Section(".zdebug_info") != nil {
		return f.DWARF()
	}
	abbrev, err := debugSectionData(f, ".debug_abbrev")
	if err != nil {
		return nil, err
	}
	info, err := debugSectionData(f, ".debug_info")
	if err != nil {
		return nil, err
	}
	str, err := debugSectionData(f, ".debug_str")
	if err != nil {
		return nil, err
	}
	d, err := dwarf.New(abbrev, nil, nil, info, nil, nil, nil, str)
	if err != nil {
		return nil, err
	}
	for _, name := range typeDWARFExtraSections {
		data, err := debugSectionData(f, name)
		if err != nil {
			return nil, err
		}
		if data == nil {
			continue
		}
		if err := d.AddSection(name, data); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func debugSectionData(f *elf.File, name string) ([]byte, error) {
	s := f.Section(name)
	if s == nil {
		return nil, nil
	}
	data, err := s.Data()
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", name, err)
	}
	return data, nil
}
