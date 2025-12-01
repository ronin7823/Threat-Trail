#!/usr/bin/env python3
"""
ThreatTrail Setup Script
"""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="threattrail",
    version="1.0.0",
    author="Your Name",
    author_email="your.email@example.com",
    description="Automated Incident Timeline Reconstructor for Security Operations",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/ThreatTrail",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
    ],
    python_requires=">=3.8",
    install_requires=[
        "python-evtx>=0.7.4",
        "pandas>=2.0.0",
        "plotly>=5.14.0",
        "jinja2>=3.1.2",
        "python-dateutil>=2.8.2",
        "colorama>=0.4.6",
        "tqdm>=4.65.0",
        "pyyaml>=6.0",
        "regex>=2023.0.0",
    ],
    entry_points={
        "console_scripts": [
            "threattrail=threattrail:main",
        ],
    },
)
