# Header parsing kept compatible with the Werkzeug versions BSGS was written against.
#
# Werkzeug 2.3 rewrote parse_options_header() to follow RFC 2231/5987 strictly.  Among other
# things it now truncates an extended (`filename*=UTF-8''...`) value at the first character that
# RFC 5987 says should have been percent-encoded, such as the `/` that urllib's default quote()
# leaves alone, and it falls back to returning the raw `UTF-8''` prefix when a value starts with
# one.  Clients were built against the older, lenient parser, so uploads whose names contain such
# characters lost most of their filename.
#
# parse_options_header() below is the Werkzeug 2.0.3 implementation (multiple=False only), which
# is what older deployments ran.
#
# Werkzeug is Copyright 2007 Pallets, licensed under the BSD-3-Clause license:
#
#   Redistribution and use in source and binary forms, with or without modification, are permitted
#   provided that the following conditions are met:
#   1. Redistributions of source code must retain the above copyright notice, this list of
#      conditions and the following disclaimer.
#   2. Redistributions in binary form must reproduce the above copyright notice, this list of
#      conditions and the following disclaimer in the documentation and/or other materials provided
#      with the distribution.
#   3. Neither the name of the copyright holder nor the names of its contributors may be used to
#      endorse or promote products derived from this software without specific prior written
#      permission.
#   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR
#   IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND
#   FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
#   CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
#   DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
#   DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
#   WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY
#   WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

import re
from typing import Dict, Optional, Tuple
from urllib.parse import unquote_to_bytes as _unquote

_option_header_piece_re = re.compile(
    r"""
    ;\s*,?\s*  # newlines were replaced with commas
    (?P<key>
        "[^"\\]*(?:\\.[^"\\]*)*"  # quoted string
    |
        [^\s;,=*]+  # token
    )
    (?:\*(?P<count>\d+))?  # *1, optional continuation index
    \s*
    (?:  # optionally followed by =value
        (?:  # equals sign, possibly with encoding
            \*\s*=\s*  # * indicates extended notation
            (?:  # optional encoding
                (?P<encoding>[^\s]+?)
                '(?P<language>[^\s]*?)'
            )?
        |
            =\s*  # basic notation
        )
        (?P<value>
            "[^"\\]*(?:\\.[^"\\]*)*"  # quoted string
        |
            [^;,]+  # token
        )?
    )?
    \s*
    """,
    flags=re.VERBOSE,
)
_option_header_start_mime_type = re.compile(r",\s*([^;,\s]+)([;,]\s*.+)?")


def unquote_header_value(value: str, is_filename: bool = False) -> str:
    """Unquotes a header value the way browsers quote them (not strictly per the RFC)."""
    if value and value[0] == value[-1] == '"':
        value = value[1:-1]
        # A filename that looks like a UNC path is returned as-is (minus the quotes).
        if not is_filename or value[:2] != "\\\\":
            return value.replace("\\\\", "\\").replace('\\"', '"')
    return value


def parse_options_header(value: Optional[str]) -> Tuple[str, Dict[str, str]]:
    """
    Parses a `Content-Type`/`Content-Disposition`-like header into `(value, {options})`, e.g.

        parse_options_header('attachment; filename="a.txt"') == ('attachment', {'filename': 'a.txt'})

    Extended `name*=charset'lang'pct-encoded` values are percent-decoded and decoded using the given
    charset (a value in an unknown or mismatched charset raises a LookupError/UnicodeDecodeError).
    """
    if not value:
        return "", {}

    value = "," + value.replace("\n", ",")
    match = _option_header_start_mime_type.match(value)
    if not match:
        return "", {}

    mimetype = match.group(1)
    options: Dict[str, str] = {}
    rest = match.group(2)
    continued_encoding: Optional[str] = None
    while rest:
        optmatch = _option_header_piece_re.match(rest)
        if not optmatch:
            break
        option, count, encoding, language, option_value = optmatch.groups()
        # Continuations don't have to supply the encoding after the first line, so track the
        # current encoding to use for subsequent lines; reset it when the continuation ends.
        if not count:
            continued_encoding = None
        else:
            if not encoding:
                encoding = continued_encoding
            continued_encoding = encoding
        option = unquote_header_value(option)

        if option_value is not None:
            option_value = unquote_header_value(option_value, option == "filename")

            if encoding is not None:
                option_value = _unquote(option_value).decode(encoding)

        if count:
            # Continuations append to the existing value (ignoring out-of-order indices).
            if option_value is not None:
                options[option] = options.get(option, "") + option_value
        else:
            options[option] = option_value

        rest = rest[optmatch.end() :]

    return mimetype, options
