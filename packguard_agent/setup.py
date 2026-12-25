from setuptools import setup, find_packages

setup(
    name="packguard-agent",
    version="1.0.0",
    packages=find_packages(),
    install_requires=[
        "requests>=2.28.0",
        "keyring>=24.0.0",
        "rich>=13.0.0",
    ],
    entry_points={
        "console_scripts": [
            "packguard=packguard_agent.cli:main",
            "pip-shim=packguard_agent.pip_shim:main",
        ],
    },
)
