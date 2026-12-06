# CLI Operations Reference

## Daily
```bash
aigent-sec scan .                 # local scan before commit
aigent-sec drift                  # check upstream version
```

## Per Release
```bash
aigent-sec scan . --format sarif --output results.sarif
aigent-sec report . --format html --output release-report.html
aigent-sec compliance soc2
```

## Weekly
```bash
aigent-sec drift
aigent-sec lint
```

## Initial Setup
```bash
aigent-sec init . --agent cursor
aigent-sec init . --agent claude
```