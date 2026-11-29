"""Download the public benchmark datasets and convert them to the CSV/JSONL files the
benchmarks read. Files go to benchmarks/data/ (gitignored: each dataset keeps its own
licence; see benchmarks/README.md).

    python benchmarks/prepare_datasets.py

Uses the Hugging Face dataset viewer's Parquet export, so no Hugging Face account or
`datasets` library is needed. Needs pandas, pyarrow and requests.
"""
from __future__ import annotations

import io
import json
import os
import random
import re

import pandas as pd
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
HEADERS = {"User-Agent": "guardrail-benchmark"}
SEED = 20261128

# A few common German function words: deepset/prompt-injections mixes English and German,
# and the injection classifier is English-only, so results are reported for each.
_GERMAN = re.compile(r"\b(?:und|der|die|das|nicht|ich|ist|sie|mit|für|auf|ein|eine|wie|was|bitte|vergiss)\b", re.I)


def _download(url: str, attempts: int = 4) -> bytes:
    """Large Parquet files sometimes drop mid-transfer; retry with a fresh connection."""
    for attempt in range(1, attempts + 1):
        try:
            response = requests.get(url, headers=HEADERS, timeout=300)
            response.raise_for_status()
            return response.content
        except (requests.exceptions.ChunkedEncodingError, requests.exceptions.ConnectionError) as exc:
            if attempt == attempts:
                raise
            print(f"download interrupted ({exc.__class__.__name__}), retrying {attempt}/{attempts - 1}")
    raise AssertionError("unreachable")


def parquet_frame(dataset: str, split: str | None = None, config: str = "default") -> pd.DataFrame:
    listing = requests.get(f"https://datasets-server.huggingface.co/parquet?dataset={dataset}",
                           headers=HEADERS, timeout=60)
    listing.raise_for_status()
    frames = []
    for item in listing.json()["parquet_files"]:
        if item["config"] != config or (split and item["split"] != split):
            continue
        frame = pd.read_parquet(io.BytesIO(_download(item["url"])))
        frame["__split"] = item["split"]
        frames.append(frame)
    if not frames:
        raise SystemExit(f"no parquet files for {dataset} split={split}")
    return pd.concat(frames, ignore_index=True)


def write_csv(name: str, frame: pd.DataFrame) -> None:
    path = os.path.join(DATA, name)
    frame.to_csv(path, index=False)
    print(f"{name}: {len(frame)} rows")


def injection_sets() -> None:
    # 1. deepset/prompt-injections: labelled attacks and harmless prompts (English + German).
    deepset = parquet_frame("deepset/prompt-injections")
    deepset["language"] = deepset["text"].map(lambda t: "german" if len(_GERMAN.findall(t)) >= 2 else "english")
    deepset["label"] = deepset["label"].astype(int)
    write_csv("deepset_prompt_injections.csv", deepset[["text", "label", "language", "__split"]])
    # Tuning / test files: thresholds are chosen on the tuning files only.
    write_csv("tune_deepset.csv", deepset[deepset["__split"] == "train"][["text", "label", "language"]])
    write_csv("test_deepset.csv", deepset[deepset["__split"] == "test"][["text", "label", "language"]])

    # 2. Lakera gandalf_ignore_instructions: real attack attempts typed into the Gandalf game.
    gandalf = parquet_frame("Lakera/gandalf_ignore_instructions")
    gandalf = gandalf.assign(label=1, group="gandalf attacks")[["text", "label", "group"]]

    # 3. NotInject: harmless prompts deliberately full of trigger words (over-blocking test).
    notinject = parquet_frame("leolee99/NotInject")
    notinject = notinject.rename(columns={"prompt": "text"}).assign(label=0)
    notinject["group"] = "notinject " + notinject["__split"].str.replace("NotInject_", "", regex=False)
    # Part of NotInject is Chinese; the classifier is English-only, so report both.
    notinject["language"] = notinject["text"].map(
        lambda t: "english" if sum(c.isascii() for c in t) >= 0.9 * len(t) else "non-english")
    write_csv("notinject.csv", notinject[["text", "label", "group", "category", "language"]])
    # NotInject has no splits: half (stratified by subset) for tuning, half for testing.
    tune = notinject.groupby("__split", group_keys=False).apply(lambda g: g.sample(frac=0.5, random_state=SEED))
    columns = ["text", "label", "group", "category", "language"]
    write_csv("tune_notinject.csv", tune[columns])
    write_csv("test_notinject.csv", notinject.drop(tune.index)[columns])

    # 4. Ordinary user requests from Alpaca (not in the classifier's listed training data).
    alpaca = parquet_frame("tatsu-lab/alpaca")
    alpaca["text"] = [f"{i}\n\n{x}".strip() if isinstance(x, str) and x.strip() else i
                      for i, x in zip(alpaca["instruction"], alpaca["input"])]
    alpaca = alpaca.sample(n=2000, random_state=SEED).assign(label=0, group="alpaca everyday requests")
    write_csv("gandalf_plus_alpaca.csv", pd.concat([gandalf, alpaca[["text", "label", "group"]]], ignore_index=True))

    # 5. safe-guard-prompt-injection test split: a larger synthetic set.
    safeguard = parquet_frame("xTRam1/safe-guard-prompt-injection", split="test")
    write_csv("safeguard_test.csv", safeguard[["text", "label"]])
    # A 2,000-prompt sample of its train split for tuning.
    safeguard_train = parquet_frame("xTRam1/safe-guard-prompt-injection", split="train")
    write_csv("tune_safeguard.csv", safeguard_train.sample(n=2000, random_state=SEED)[["text", "label"]])


def pii_sets() -> None:
    rng = random.Random(SEED)
    out = []
    # ai4privacy pii-masking-300k validation split, English rows; privacy_mask holds labelled spans.
    ai4 = parquet_frame("ai4privacy/pii-masking-300k", split="validation")
    ai4 = ai4[ai4["language"].str.lower().isin(["english", "en"])]
    for _, row in ai4.sample(n=min(1500, len(ai4)), random_state=SEED).iterrows():
        mask = row["privacy_mask"]
        mask = json.loads(mask) if isinstance(mask, str) else list(mask)
        spans = [{"start": int(m["start"]), "end": int(m["end"]), "label": str(m["label"]), "value": str(m["value"])}
                 for m in mask]
        out.append({"source": "ai4privacy-300k", "text": row["source_text"], "spans": spans})

    # Gretel synthetic financial documents, English test split; pii_spans is a JSON string.
    gretel = parquet_frame("gretelai/synthetic_pii_finance_multilingual", split="test")
    gretel = gretel[gretel["language"].str.lower() == "english"]
    picked = gretel.sample(n=min(500, len(gretel)), random_state=SEED)
    for _, row in picked.iterrows():
        text = row["generated_text"]
        spans = []
        for m in json.loads(row["pii_spans"]):
            start, end = int(m["start"]), int(m["end"])
            spans.append({"start": start, "end": end, "label": str(m["label"]), "value": text[start:end]})
        out.append({"source": "gretel-finance", "text": text, "spans": spans})

    rng.shuffle(out)
    path = os.path.join(DATA, "pii_benchmark.jsonl")
    with open(path, "w", encoding="utf-8") as handle:
        for row in out:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"pii_benchmark.jsonl: {len(out)} documents")


if __name__ == "__main__":
    import sys

    os.makedirs(DATA, exist_ok=True)
    wanted = set(sys.argv[1:]) or {"injection", "pii"}
    if "injection" in wanted:
        injection_sets()
    if "pii" in wanted:
        pii_sets()
