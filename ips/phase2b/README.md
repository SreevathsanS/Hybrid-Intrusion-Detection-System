# Completed-flow detection

Run from the repository root on Python 3.10 with the [CICIDS2017 archive](https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset). Training overwrites the candidate and its evaluation report. Comparison retrains the Phase 2 reference in memory.

```sh
python -m pip install -r ips/requirements-ml.txt
python -m unittest discover -s ips/test -v
python -m ips.phase2b.train /path/to/cic.zip
python -m ips.phase2b.compare /path/to/cic.zip
```

## Runtime

The original five-packet classifier and its 0.85 blocking cutoff remain in place. At timeout the expiry worker scores remaining flows, including those with fewer than five packets, in batches outside the flow lock. Scores of at least 0.98 generate a warning only. The classifier uses destination port plus the original features and predicts attack versus benign. It cannot identify the attack family or stop a completed connection. A separate 100 ms minimum rate window prevents the volumetric rule from treating the first packet as a million packets per second.

## Evaluation

Identical original 17-feature vectors share a partition by pandas hash. The test partition matches Phase 2. The binary classifier used 502,625 training rows across 15 labels and 363,000 validation rows. Of 13 thresholds, 0.98 was the lowest meeting a validation false-positive ceiling of 0.08% for the additional classifier alone. See [validation and test counts](results.json) and [paired scores](comparison.json). Each label lists flagged flows followed by total flows.

| Completed-flow simulation on 200,000 original-category rows | Accuracy | Recall | False positives |
| --- | ---: | ---: | ---: |
| Retrained Phase 2 | 99.315% | 96.90% | 174 |
| Retrained Phase 2 or additional alert | 99.469% | 97.70% | 176 |
| Additional detector alone | 99.012% | 95.00% | 51 |

The additional detector flagged 14,962 of 16,825 short attack flows and 47 of 112,149 short benign flows. Among the six added categories it flagged 237 of 1,053 attacks. It missed all tested XSS, SQL injection and infiltration examples. Some categories have very few examples. Across the entire 664,850-row test partition its accuracy was 98.867% and its false-positive rate was 0.0310%.

Both models receive completed CSV flows in the paired comparison. Live traffic has partial flows, different packet lengths, possibly one-way visibility and earlier rule decisions. The original saved model may have seen test rows. The fresh reference excludes them. The combined approach was chosen after inspecting candidate performance on this benchmark. Port correlations and repeated capture conditions can inflate results. Validate on independent packet captures before changing enforcement. No VMware or Linux queue performance is inferred from these numbers.
