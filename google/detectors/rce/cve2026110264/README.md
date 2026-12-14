# Tsunami Detector for GitLab CE/EE & Onigmo Range Repeat Integer Overflow RCE (CVE-2026-110264)

`Cve2026110264Detector` detects **CVE-2026-110264**, a critical
pre-authentication Remote Code Execution vulnerability in GitLab Community
Edition (CE) and Enterprise Edition (EE) (`>= 7.0 < 18.11.13`,
`>= 19.0.0 < 19.0.10`, `>= 19.1.0 < 19.1.9`, `>= 19.2.0 < 19.2.9`,
`>= 19.3.0 < 19.3.6`, `>= 19.4.0 < 19.4.3`, `>= 19.5.0 < 19.5.1`).

When GitLab renders or previews an Org-mode (`.org`) document via `org-ruby`
(`<= 0.9.12`), `Orgmode::Headline#parse_keywords` interpolates user-supplied
`#+TODO:` keywords directly into `Regexp.new("^#{@keyword}\\s*")` without
`Regexp.escape`. In unpatched Onigmo (`compile_range_repeat_node` in
`regcomp.c`), `reg->num_repeat` is incremented and stored in a signed 16-bit
`MemNumType` (`short`, max `32,767`) without checking for 16-bit signed integer
overflow. Supplying `32,768` range-repeat quantifiers (`a{,9}`) wraps
`(MemNumType)reg->num_repeat` to `-32,768` without raising `RegexpError`,
enabling out-of-bounds memory indexing before `repeat_stk` in `match_at`.

## Build and Test

```bash
./gradlew test
```
