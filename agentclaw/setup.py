"""Setup script for AgentClaw."""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="agentclaw",
    version="0.1.0",
    author="AgentClaw Team",
    author_email="security@agentclaw.dev",
    description="Open-source tool that tries to hack your AI agents before attackers do",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/agentclaw/agentclaw",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Topic :: Security",
        "Topic :: Software Development :: Testing",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
    ],
    python_requires=">=3.10",
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "agentclaw=agentclaw.cli:main",
        ],
    },
    include_package_data=True,
    package_data={
        "agentclaw": ["../attack_prompts/*.json"],
    },
    keywords="ai agent security scanner prompt injection vulnerability",
    project_urls={
        "Bug Reports": "https://github.com/agentclaw/agentclaw/issues",
        "Source": "https://github.com/agentclaw/agentclaw",
        "Documentation": "https://github.com/agentclaw/agentclaw#readme",
    },
)
