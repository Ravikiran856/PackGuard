# PackGuard Agent (`packguard-agent`)

Pre-install security gate, Ed25519 request signer, and localhost PyPI proxy for `pip`.

## Install via `pipx` (Recommended)

```bash
pipx install packguard-agent
```

Or from local source:

```bash
pipx install ./packguard_agent
```

## Quick Start

```bash
# Point at your hosted PackGuard backend
export PACKGUARD_API_URL="https://your-packguard-backend.run.app"

# Link this laptop to your PackGuard mobile app
packguard login

# Install the pre-install pip shim
packguard install-shim

# Check active mobile session & proxy status
packguard status
```

## Building a Standalone Windows `.exe` (PyInstaller)

```powershell
cd packguard_agent
pip install pyinstaller
pyinstaller build_exe.spec
# Output: dist\packguard.exe
```
