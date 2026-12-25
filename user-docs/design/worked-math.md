# Worked math

The statistics and counts the detectors use, by hand, so you can check any finding yourself.

## Shannon entropy

Entropy measures how unpredictable the characters of a string are. For each distinct
character, take its share `p` of the string; then

```text
H = -( p1·log2(p1) + p2·log2(p2) + ... )        bits per character
```

| String | Characters | Calculation | H |
|---|---|---|---|
| `aaaa` | one character, `p = 1` | `-(1·log2 1)` | 0 |
| `aabb` | `a` and `b`, `p = 1/2` each | `-(½·log2 ½ + ½·log2 ½)` | 1 |
| `abcd` | four, `p = 1/4` each | `-4·(¼·log2 ¼)` | 2 |
| `images` | `i, m, a, g, e, s`, `p = 1/6` each | `log2 6` | 2.585 |

Entropy never exceeds `log2(number of distinct characters)`, and so never exceeds
`log2(length)`. Encoded or random data uses many characters about equally, so it sits near that
ceiling; ordinary words repeat letters and sit lower (the baseline here is 2.8).

**Why the cutoff is 3.5.** Hex uses 16 symbols, so it can never exceed `log2(16) = 4.0`
(`0123456789abcdef` scores exactly 4.0). A real dnscat2 name,
`147901b8d3df9cc46c59d600078b3316ce` (34 characters), scores 3.682.

## Counting DNS names

One random-looking name is weak evidence. The detector counts *different* names for one host
and parent domain in any 60-second window. The `dns-dnscat2.pcap` capture has 12 different
coded names (at least 30 characters and 3.5 bits), which meets the cutoff of 10; its 12 names
of any kind miss the cutoff of 30, so the finding is MEDIUM.

## Coefficient of variation (beaconing)

The gaps between consecutive connections are `g1, g2, ...`. Then

```text
CV = sample standard deviation of the gaps / mean of the gaps
```

The sample standard deviation divides by `n - 1`, because the gaps are a sample of a longer
behaviour, not all of it.

### A beacon with jitter that still fires

Twenty connections; the 19 gaps in seconds are `60, 63, 57, 66, 54, 61, 59, 64, 56` twice,
then `60`.

- Mean: `1140 / 19 = 60`
- Sum of squared deviations from the mean: `248`
- Sample variance: `248 / 18 = 13.78`, standard deviation `3.71`
- **CV = 3.71 / 60 = 0.062**, below 0.15: fires.

### Jitter large enough to evade

Gaps: `42, 78, 51, 66, 45, 72, 58, 63, 84, 55`, then the first nine again (19 gaps).

- Mean: `1173 / 19 = 61.74`
- Sample variance `189.6`, standard deviation `13.77`
- **CV = 13.77 / 61.74 = 0.223**, above 0.15: does not fire.

For random delay spread evenly over ±j, CV = j / √3: ±25% gives 0.144 (fires) and ±30% gives
0.173 (missed).

### Two repeating gaps

99 gaps alternating 0.5 s and 2 s have CV 0.607, far above 0.15. But all of them sit at one of
two lengths (at least 90% is needed), both are at least 0.25 s, and there are 100
connections, so the pair is flagged.

## Port-scan fan-out

Keep only connections that were refused, ignored or left unused. Slide a 60-second window and count the
different ports tried on each single host, and the different hosts tried on each single port.
A finding needs either count to reach 20, or 50 different host-and-port pairs in total.

Attempts on one host at 0 s (port 22), 20 s (port 80) and 70 s (port 8080): at 70 s the first
has left the window, so the peak is 2 ports.

