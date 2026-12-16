// Copyright (C) 2026 Christian Rößner
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package managedresource

import (
	"encoding/pem"
	"strings"
)

// OnePEMBlock returns the PEM block a text consists of, and reports whether the text is exactly one block of
// the type with nothing but white space around it. pem.Decode passes over text before a block, also a
// malformed block, and stops at the end of the first block it reads; a stored field must not carry what a
// parser skipped, so the block that was read is encoded again and has to give the same text.
func OnePEMBlock(text, blockType string) (*pem.Block, bool) {
	block, _ := pem.Decode([]byte(text))
	if block == nil || block.Type != blockType || len(block.Headers) > 0 {
		return nil, false
	}

	if withoutSpace(text) != withoutSpace(string(pem.EncodeToMemory(block))) {
		return nil, false
	}

	return block, true
}

// withoutSpace returns a text without the white space PEM allows between its lines.
func withoutSpace(text string) string {
	return strings.Map(func(char rune) rune {
		if strings.ContainsRune(" \t\r\n", char) {
			return -1
		}

		return char
	}, text)
}
