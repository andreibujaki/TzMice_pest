# Lab fixtures

| Path | Purpose |
|------|---------|
| `bait-strings.txt` | Harmless IoC string corpus for offline string hunts |
| `clean/` | Should score low / no Likely TZRat |
| `suspicious/` | Weak/contextual signals (e.g. lone scrcpy mention) |
| `tzrat-simulated/bugreport.zip` | Synthetic bugreport → expect high confidence |
| `tzrat-simulated/devices.csv` | MDM fleet sample (one dirty row, one clean) |

```powershell
python tzmice.py trap android --bugreport .\fixtures\tzrat-simulated\bugreport.zip
python tzmice.py trap mdm --input .\fixtures\tzrat-simulated\devices.csv
python -m pytest tests -q
```

These are **not** malware samples.
