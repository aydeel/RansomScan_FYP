# ThreatFlow

**A Lightweight Agentless Malicious Network Activity Early Warning System Using Shannon Entropy and Random Forest Classifier**

Final Year Project (CSP650), Bachelor of Computer Science (Hons.) Computer Networks, Universiti Teknologi MARA.
Author: Aidil Farhan bin Badrul Hisham. Supervisor: Prof. Dr. Kamarularifin Bin Abd Jalil.

ThreatFlow (formerly RansomScan) watches the network traffic of the computer it runs on and warns the administrator when it sees
**data exfiltration**, **brute-force login attempts** or **traffic flooding**. It looks only at flow metadata
(addresses, ports, packet sizes and timing), never at payload content, so it works on encrypted traffic and
needs no endpoint agent, network tap or GPU.

## How it works

1. **Capture**: Scapy captures packets on the selected adapter and keeps only each packet's time and size.
2. **Flows**: packets are grouped into 5-tuple flows. A flow is scored once, when it has been idle for 3 s,
   1 s after a FIN/RST, or in 100-packet segments for long transfers.
3. **Features**: packet count, flow duration, Shannon entropy of packet sizes, Shannon entropy of
   inter-arrival times, and connection rate (connections to the same service in the last 10 s).
4. **Adaptive gate**: a flow is classified only if it is unusual compared with the host's own recent benign
   traffic (entropy threshold, volume threshold, or connection rate above 10). Flows that trip the gate never
   update the baseline, so a long attack cannot raise the thresholds.
5. **Classification**: a Random Forest labels the flow BENIGN, MALICIOUS (exfiltration), BRUTEFORCE or FLOOD.
6. **Alerting**: a CustomTkinter dashboard and optional Telegram messages name the type of activity.

## Repository layout

| Path | Contents |
|---|---|
| `threatflow.py` | The application (dashboard, capture engine, detector, alerts) |
| `model.pkl` | Trained four-class Random Forest |
| `data/dataset_multiclass.csv` | Labelled training dataset (12,005 flows) |
| `tools/pcap_extract.py` | Offline extractor: turns .pcap files into flows using the same rules as the live sensor |
| `tools/append_to_dataset_v3.py` | Rebuilds the dataset from session logs (needs the `logs/` folder, not included) |
| `tools/train_random_forest_v2.py` | Trains the model and writes `model_v2.pkl` |
| `tools/evaluate_model.py` | Random-split and leave-one-session-out evaluation |
| `attack_sim/` | Scripts used to generate test traffic in the lab (see the warning below) |

## Running it

Requirements: Windows 10/11, Python 3.10+, [Npcap](https://npcap.com/), and administrator rights for live capture.

```bash
pip install -r requirements.txt
python threatflow.py
```

Choose the capture adapter in **Settings**, then press **Start Monitoring**. Demo mode generates synthetic
traffic for presentations; Demo results are labelled DEMO and are never used as evidence.

### Building a Windows .exe

Run `build_exe.bat` from the repository folder (with the venv present). It installs PyInstaller and builds
`dist\ThreatFlow\ThreatFlow.exe`. Keep the whole `dist\ThreatFlow` folder together. The target PC still needs
Npcap, and Windows will ask for Administrator rights. Settings and logs are written next to the .exe.
Use `build_exe.bat debug` to get a console window that shows error messages.

### Telegram alerts (optional)

Copy `threatflow_config.example.json` to `threatflow_config.json` and fill in your own bot token and chat ID,
or set the environment variables `THREATFLOW_TG_TOKEN` and `THREATFLOW_TG_CHAT`.
`threatflow_config.json` is listed in `.gitignore`; never commit a real token.

## Results

Evaluated on 12,005 labelled flows from lab sessions (VMware + GNS3) and the CICIDS2017 dataset:

| Evaluation | Accuracy | Brute-force recall | Flood recall | Exfiltration recall |
|---|---|---|---|---|
| Stratified random split (70/30) | 99.53% | 99.8% | 99.8% | 94.7% |
| Leave-one-session-out | 79.07% | 97.4% | 95.9% | 24.7% |

The random split is optimistic because flows from the same session appear in both training and test data.
The leave-one-session-out result is the better estimate of performance on unseen attacks. Exfiltration
made of uniformly sized packets is largely missed; see Chapter 4 of the report for the full discussion.

Reproduce the numbers with:

```bash
python tools/evaluate_model.py
```

## Attack simulation scripts

The scripts in `attack_sim/` generate high-entropy transfers, SSH login attempts and HTTP floods. They were
used only inside an isolated lab network against machines owned by the author. Do not run them against
systems you do not own or have permission to test.

## Data sources

- Lab sessions recorded with the prototype in a VMware/GNS3 testbed.
- CICIDS2017: Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). Toward generating a new intrusion
  detection dataset and intrusion traffic characterization. *ICISSP 2018*, 108-116.
  Raw captures were processed with `tools/pcap_extract.py`; the captures themselves are not included.
