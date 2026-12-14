# Sammich Tuner for Linux (Steam + Proton)

Builds a Linux version of [Sammich Tuner](https://github.com/SammichVendor/sammich-tuner) for VODKA
running as a non-Steam game under Proton. No upstream code is stored here.

`port.py` downloads the latest signed upstream release, checks the publisher's Ed25519 signature and
SHA-256, then patches it into `sammich_tuner_linux.py`. If upstream changed a patched spot, it stops.

    python3 port.py
    python3 sammich_tuner_linux.py

- Finds the Proton prefix of VODKA by itself (override: `SAMMICH_PREFIX=/path/to/compatdata/<id>/pfx`)
- Translates the launcher's Windows paths (`Z:\`, `C:\`) to Linux paths
- Reads LARP_* from the Steam launch options and the prefix's Windows environment
- Opens VODKA via Steam, app window in a Chromium-based browser (override: `SAMMICH_BROWSER`)
- Not available on Linux: NVIDIA driver profile tab (NVAPI). The self-updater is disabled; run `port.py` again instead.
