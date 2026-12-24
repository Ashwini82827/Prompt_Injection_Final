"""
Reproducible DistilBERT Fine-Tuning Script for Layer 3 Prompt Injection Classification.

This script DOES NOT fabricate metrics or datasets. Supply a real labelled CSV file
with columns: `text,label` (where label: 0 = BENIGN, 1 = POTENTIAL_INJECTION),
for example from a publicly licensed benchmark dataset (e.g. deepset/prompt-injections).

Usage:
    python scripts/train_distilbert.py --csv path/to/labelled_dataset.csv --output models/distilbert-pi
"""
import argparse
import json
import os
from typing import Tuple

import numpy as np


def compute_metrics(preds: np.ndarray, labels: np.ndarray) -> Tuple[dict, list]:
    tp = int(np.sum((preds == 1) & (labels == 1)))
    tn = int(np.sum((preds == 0) & (labels == 0)))
    fp = int(np.sum((preds == 1) & (labels == 0)))
    fn = int(np.sum((preds == 0) & (labels == 1)))
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = (2 * precision * recall) / max(1e-9, precision + recall)
    acc = (tp + tn) / max(1, len(labels))
    cm = [[tn, fp], [fn, tp]]
    return {
        "accuracy": round(acc, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
    }, cm


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", required=True, help="CSV with columns: text,label (0=benign, 1=injection)")
    parser.add_argument("--base-model", default="distilbert-base-uncased")
    parser.add_argument("--output", default="models/distilbert-pi")
    parser.add_argument("--epochs", type=int, default=3)
    args = parser.parse_args()

    if not os.path.isfile(args.csv):
        raise FileNotFoundError(f"Dataset CSV not found: {args.csv}")

    # Heavy ML imports stay local to the training script
    import csv
    from sklearn.model_selection import train_test_split
    from transformers import (
        AutoModelForSequenceClassification,
        AutoTokenizer,
        Trainer,
        TrainingArguments,
    )
    import torch

    texts, labels = [], []
    with open(args.csv, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            texts.append(row["text"])
            labels.append(int(row["label"]))

    # Stratified split preventing train/val/test leakage
    x_train, x_temp, y_train, y_temp = train_test_split(texts, labels, test_size=0.3, stratify=labels, random_state=42)
    x_val, x_test, y_val, y_test = train_test_split(x_temp, y_temp, test_size=0.5, stratify=y_temp, random_state=42)

    tokenizer = AutoTokenizer.from_pretrained(args.base_model)

    class _DS(torch.utils.data.Dataset):
        def __init__(self, txts, lbls):
            self.enc = tokenizer(txts, truncation=True, padding=True, max_length=256)
            self.lbls = lbls

        def __len__(self):
            return len(self.lbls)

        def __getitem__(self, idx):
            item = {k: torch.tensor(v[idx]) for k, v in self.enc.items()}
            item["labels"] = torch.tensor(self.lbls[idx])
            return item

    model = AutoModelForSequenceClassification.from_pretrained(args.base_model, num_labels=2)
    os.makedirs(args.output, exist_ok=True)
    trainer = Trainer(
        model=model,
        args=TrainingArguments(
            output_dir=os.path.join(args.output, "checkpoints"),
            num_train_epochs=args.epochs,
            per_device_train_batch_size=16,
            eval_strategy="epoch",
            save_strategy="no",
            logging_steps=20,
        ),
        train_dataset=_DS(x_train, y_train),
        eval_dataset=_DS(x_val, y_val),
    )
    trainer.train()
    pred_out = trainer.predict(_DS(x_test, y_test))
    preds = np.argmax(pred_out.predictions, axis=-1)
    metrics, cm = compute_metrics(preds, np.array(y_test))

    model.save_pretrained(args.output)
    tokenizer.save_pretrained(args.output)
    with open(os.path.join(args.output, "evaluation_report.json"), "w", encoding="utf-8") as f:
        json.dump({"metrics": metrics, "confusion_matrix": cm, "test_samples": len(y_test)}, f, indent=2)
    print("Saved fine-tuned DistilBERT model to:", args.output)
    print("Test Metrics:", metrics, "Confusion Matrix:", cm)


if __name__ == "__main__":
    main()
