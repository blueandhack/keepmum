---
title: How it works
description: Detect, mask, restore, and fail closed.
---

```
Claude Code ─┐                            ┌──▶ Anthropic API
Codex       ─┤                            │
Antigravity ─┤                            │
Gemini CLI  ─┼─▶ keepmum (on your Mac) ───┼──▶ OpenAI API
pi          ─┤   detect → mask            │
opencode    ─┘                            └──▶ Google (Gemini API, Code Assist)
  real values  ◀── restore ◀───────────────── placeholders only
```

## 1. Detect

Two layers, cheapest first:

- 96 rules, plus entropy and checksum checks: provider keys (formats from gitleaks and TruffleHog), secrets in command-line flags, config files and plain sentences, and, with personal data on, emails, phone numbers, SSNs and dates of birth.
- [OpenAI Privacy Filter](https://huggingface.co/openai/privacy-filter), an open-weight token classifier, for secrets in context and, optionally, personal data such as names and addresses. It runs in pf-serve, a small native program on [privacy-filter.cpp](https://github.com/localai-org/privacy-filter.cpp) that uses the Mac's GPU through Metal. You can turn it off and run on the rules alone (`keepmum model off`, see [Rules only](/docs/masking/rules-only/)).

A deterministic refinement step then drops what the model gets wrong: UUIDs, hashes, request IDs, timestamps, paths, placeholders and documented example keys. File names with an extension (`guard-20261104-231405.md`, `bench/results/PHASE0.md`) are not taken for secrets by the entropy check or the model, and the model's emails without an `@` are dropped. The entropy check, which judges by shape alone, also passes over a compiler's mangled symbols (`$s5MyApp11ContentViewV4body…`, `_ZN4core3ptr…`), names a tool built with a short hash in them (`css-1x9k2mq-Container`, an ARN's `security-group/sg-0a1b…`) and content addresses (`ipfs://Qm…`, a Go `BuildID`); a token whose format a rule knows is masked wherever it is, file name or not.

**Guesses and exact finds.** The model, the entropy check and the generic `password = …` and `--token …` rules guess: they find secrets no format names, and are wrong now and then on ids, hashes, images and patterns. Format rules (`ghp_…`, `sk_live_…`, `AKIA…`) and values keepmum masked before are exact. Two kinds of guess are set aside:

- in text the model wrote itself (its words, the commands and edits it asks for): any real value there came from a request, where keepmum masked it (it is masked again, exactly) or sent it already. A guess there only took the model's own grep patterns, hashes it quoted to compare and request ids it named for secrets;
- at a value the provider already has as it is: shown unmasked in a message an earlier request sent, or written by the model (a label its own script prints). Masking it now would change that message, and with it the prompt cache. What decides is what went out, not the text before masking: a value that went inside a wider masked one was not sent. The other way too: a value that went out masked stays masked, in that message and in every later one, even once it turns out to be no secret (a key's fingerprint the model computes bare, then labels `SHA256:`). The model reads each value one way: the same placeholder wherever it is, never the placeholder in one place and the value in another.

A guess never hides an exact find. Where both found a value, the exact find's span is masked, whatever the guess took with it (a name and `=` as in `val=<email>`, a flag, a quote, a sed's `s/`): a guess that took `STRIPE_SECRET_KEY:<base64>` gives way to the decoded base64 alone, so the name is not masked, and setting a guess aside never leaves a value an exact find would have masked. Base64 of nothing secret (keepmum's own placeholders, a plain word) is no secret either.

Of the 13 false masks the live tests found on Nov 22-23, 2026, every one came from a guess, and nine were of one of those kinds; the rest are handled by the refinement above. What you type and what tools return are guessed at as before.

Output a command printed encoded is decoded and scanned too: a hex dump (`xxd`, `hexdump -C`, `od` in any layout), `od -c`, plain hex, hex bytes after a label or in a list (`bytes: 47 49 …`, `0x47, 0x49, …`, Python's `['0x47', '0x9', …]` and `bin()` and `'\x47'` lists, as scripts models write print them) and base64. A dump's lines are also read with what a tool put before each one taken out (`grep -n`'s number, `grep -H`'s file name, `cat -n`'s, a quote mark, a table's `|`, colour codes), characters or bytes a script printed with a counter on each (`00:R` a line, `00:47 01:49 …`, `[0]=g`, `(0, 'g')`) are read without the counters as one block, a text column that itself reads as hex (`xxd -c 2`) is not taken for bytes, and text in UTF-16 (as PowerShell and Notepad write it) is read as text. A block whose decoded text holds a secret, or a value masked before, is masked whole, so `xxd .env` or `base64 < .env` cannot carry a key out in hex or in pieces. Only decoded text is scanned, and only by the rules and the values masked before, so a hash or an image is left alone.

Text a command shows with its characters escaped is read as the text it is: `cat -v` and `cat -A` (`M-eM-<M- …`), `\xe5\xbc\xa0` (a Python bytes repr), `\345\274\240` (`sed -n l`, the file names `git status` quotes, `printf %q`), `\u5f20` (JSON), `%E5%BC%A0` (a URL), `=E5=BC=A0` (quoted-printable mail) and `&#24352;` or `&amp;` (HTML). A run of escapes is read so when it has four or more, or a character beyond ASCII, or a letter or digit on each side: an escape inside a word is part of it (`Tr0ub4dor%263x`, `thornbury%40acme.com`), and a lone `%20` between words is left as it is. What a terminal shows as nothing is read as nothing: the NUL after each letter of UTF-16 text (raw, `^@`, `\u0000`, `\x00`), colour codes (`grep --color` puts them inside the value it matched) and zero-width characters. Every detector reads it decoded, the Privacy Filter model included, and what it finds is masked as it was written. So a key or a name escaped is found as itself, and escapes are never taken for a name.

A dump in a layout of a model's own (its own offsets, bytes in decimal, octal or hex, a text column or none) is read by its shape: consecutive lines of byte fields are one block, read in the base their text column shows, so a secret split over rows is found whole and the whole block is masked. `od -c` is read as bytes too, a character beyond ASCII as GNU or BSD od prints it. A model's guess at part of a dump (a phone number in `345 214 227`, a secret in a text column's `31xD.LOG_LEVEL=i`) is dropped: the text the dump encodes is what is judged, whole. A secret found inside an encoded block is learned as itself, so a later dump of it in any form is masked too. And a value masked before is found in base64 (any alignment, URL-safe), base32, hex or decimal byte codes however the encoding is cut, grouped, folded, labelled or joined. A secret is also found reversed, and encoded twice (the decimal codes of its base64, its base64 reversed): a model shown its base64 masked tried both to rebuild a key. What a model computes beyond that, such as a XOR or a shift of each byte, is not looked for. A value is masked everywhere in a text it was found in, not only where a rule saw it, and an encoding is masked alone: a name printed beside it (`DATABASE_URL <base64>`) stays, though it is made of base64's characters too. A value masked before is found with an escape's or a short flag's letter joined on (`s/\Q<key>\E/`, a literal `\n<key>`, `-p<password>`), and so are the formats the rules know; a secret is found inside a longer token too, from where it starts, and a value that begins or ends with a mark (`!Tr0ub4dor&3x`) is found with a word right next to it. A secret masked before is found spelled out: with marks between its characters (a Python list of them, spaced, one a line, string pieces joined, PHP's `\/`, a shell's backslashes, a mark doubled as Compose and ConfigParser write `$$` and `%%`), and down a table's column, a row a character beside its index and code. Any 12 of its characters in a row are enough, for secrets of 13 characters or more.

The injection check reads bytes a command printed as escapes (`b'\x89PNG…'`) as the text they are, or as `[data]` when they are binary: an instruction hidden in escapes is still read, and a picture's compressed data is not taken for one.

## 2. Mask

Each value becomes a placeholder derived from a secret per-install key (HMAC-SHA256). The same value always gets the same placeholder, so the provider's prompt cache keeps working. You [choose what is masked](/docs/masking/what-gets-masked/): turn off a type (names, dates…), add your own patterns, and list exceptions. Values live only in memory and are cleared when keepmum exits.

## 3. Restore

Placeholders in the model's answers are swapped back on your Mac, including in streamed text and in tool inputs (file edits, shell commands). Each value goes back in the syntax around its placeholder: quoted for the shell in a command, escaped in a JSON file or in Codex's JavaScript tool calls, so `p@ss$word` or `c0rrect\horse` arrives exactly as it was. What keepmum wrote for a value is learned as that value, so a command nested in quotes inside quotes (`docker exec app bash -c "cat <<EOF …"`) comes back in the agent's history masked as the model wrote it. A placeholder the model lowercased in a file name is still put back; a command holding one it mistyped is not run, and the model is told which one it meant.

The model's thinking is restored too: Claude Code's thinking blocks, Codex's reasoning summaries and Gemini's thoughts show real values, not placeholders. Thinking is signed (Anthropic checks the signature when your agent sends it back), so keepmum keeps each one as the model wrote it and sends that, placeholders and all. After a restart keepmum no longer has them, and masks every value it knows in the thinking your agent sends back instead. Gemini's thoughts are restored piece by piece as they stream, so a placeholder split across two pieces stays as it is.

[Tools that reach the network](/docs/masking/network-tools/) get only what they need: an MCP server gets back the values it returned itself (Gmail can open the thread it found), web search, web fetch and image generation keep placeholders, and none of them ever gets a secret. The same holds when Codex calls an MCP server from inside one of its JavaScript tool calls, next to a command that gets the real value, and in opencode's Code Mode scripts, which reach MCP servers and the web (`fetch`) themselves. A placeholder inside a web address in the answer's text stays too, since showing the answer would load an image or a link from that address. A prompt-injected request cannot send your keys to the internet.

## 4. Fail closed

If scanning fails, the body is malformed or compressed in a way keepmum cannot read, a request targets an endpoint keepmum does not scan, or a client opens a WebSocket, the request is blocked and never sent raw.
