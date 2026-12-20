## IPS model checks

Run from the repository root in a fresh Python 3.10 environment. These dependencies cover offline ML tests and training only.

```sh
python -m pip install -r ips/requirements-ml.txt
python -m unittest discover -s ips/test -v
python -m ips.train /path/to/cicids-csv-directory --output trained
```

Training expects CICIDS2017 flow CSVs covering all nine labels in [feature_extractor.py](feature_extractor.py). CPU is the default. Use `--device cuda` for compatible GPUs. Keep the generated JSON and encoder together. Only load trusted joblib artifacts.

The model uses 17 ordered inputs. Duration and interarrival times are in microseconds, rates are per second, and the first observed sender defines the forward direction. Host windows summarize one source across connections and therefore differ from bidirectional training flows.

The tests verify feature calculations and saved model compatibility. Validate accuracy, false positives and latency on independent traffic before enabling live blocking.
