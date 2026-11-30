// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package procs // import "go.opentelemetry.io/obi/pkg/internal/procs"

import (
	"bufio"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unsafe"
)

const symbolTableReadBufferSize = 64 << 10

type Sym struct {
	Name string
	Off  uint64
	// Value is the raw ELF virtual address; Off may be a translated file offset.
	Value uint64
	Len   uint64
	Prog  *elf.Prog
}

func SymbolsMatching(f *elf.File, table elf.SectionType, keep func(name string) bool) ([]elf.Symbol, error) {
	sec := f.SectionByType(table)
	if sec == nil {
		return nil, elf.ErrNoSymbols
	}
	if int(sec.Link) >= len(f.Sections) {
		return nil, fmt.Errorf("symbol names section index %d out of range", sec.Link)
	}
	names, err := f.Sections[sec.Link].Data()
	if err != nil {
		return nil, fmt.Errorf("reading symbol names: %w", err)
	}

	decode := decodeSymbol64
	entry := make([]byte, elf.Sym64Size)
	if f.Class == elf.ELFCLASS32 {
		decode = decodeSymbol32
		entry = entry[:elf.Sym32Size]
	}

	r := bufio.NewReaderSize(sec.Open(), symbolTableReadBufferSize)
	if _, err := io.ReadFull(r, entry); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, elf.ErrNoSymbols
		}
		return nil, fmt.Errorf("reading symbol table: %w", err)
	}

	var matched []elf.Symbol
	for {
		if _, err := io.ReadFull(r, entry); err != nil {
			if errors.Is(err, io.EOF) {
				return matched, nil
			}
			return nil, fmt.Errorf("reading symbol table: %w", err)
		}
		sym, nameOffset := decode(f.ByteOrder, entry)
		name := cString(names, nameOffset)
		if keep(unsafe.String(unsafe.SliceData(name), len(name))) {
			sym.Name = string(name)
			matched = append(matched, sym)
		}
	}
}

func decodeSymbol64(order binary.ByteOrder, b []byte) (elf.Symbol, uint32) {
	return elf.Symbol{
		Info:    b[4],
		Other:   b[5],
		Section: elf.SectionIndex(order.Uint16(b[6:])),
		Value:   order.Uint64(b[8:]),
		Size:    order.Uint64(b[16:]),
	}, order.Uint32(b)
}

func decodeSymbol32(order binary.ByteOrder, b []byte) (elf.Symbol, uint32) {
	return elf.Symbol{
		Value:   uint64(order.Uint32(b[4:])),
		Size:    uint64(order.Uint32(b[8:])),
		Info:    b[12],
		Other:   b[13],
		Section: elf.SectionIndex(order.Uint16(b[14:])),
	}, order.Uint32(b)
}

func cString(table []byte, offset uint32) []byte {
	if int(offset) >= len(table) {
		return nil
	}
	s := table[offset:]
	if end := bytes.IndexByte(s, 0); end >= 0 {
		return s[:end]
	}
	return s
}
