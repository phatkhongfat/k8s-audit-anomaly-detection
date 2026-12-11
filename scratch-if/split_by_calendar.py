#!/usr/bin/env python3
# Chia lai dataset_calendar/all_labeled.parquet THEO DUNG RANH GIOI LICH
# (TRAIN benign 25-29/11, VAL benign 30/11, TEST hon hop 01-05/12) thay cho
# chronological 70/15/15 generic cua label_events.py. Feasibility/trial-only
# — khong phai split chinh thuc cuoi cung cua khoa luan (TEST se con thay doi
# vi dang thu tiep tuc toi 05/12).
import pandas as pd

df = pd.read_parquet("scratch-if/dataset_calendar/all_labeled.parquet")
df["stage_ts"] = pd.to_datetime(df["stage_ts"], utc=True)

pre_train = df[df["stage_ts"] < "2026-11-25"]
train = df[(df["stage_ts"] >= "2026-11-25") & (df["stage_ts"] < "2026-11-30")]
val = df[(df["stage_ts"] >= "2026-11-30") & (df["stage_ts"] < "2026-12-01")]
test = df[df["stage_ts"] >= "2026-12-01"]

print(f"Truoc TRAIN (24/11, setup/buffer, KHONG dung): {len(pre_train)} dong, "
      f"{pre_train['stage_ts'].min()} .. {pre_train['stage_ts'].max()}")
for name, part in (("TRAIN 25-29/11", train), ("VAL 30/11", val), ("TEST 01-05/12 (partial)", test)):
    print(f"{name}: {len(part)} dong, nhan={part['label'].value_counts().to_dict()}, "
          f"{part['stage_ts'].min()} .. {part['stage_ts'].max()}")

train.to_parquet("scratch-if/dataset_calendar/dataset_train.parquet", index=False)
val.to_parquet("scratch-if/dataset_calendar/dataset_val.parquet", index=False)
test.to_parquet("scratch-if/dataset_calendar/dataset_test.parquet", index=False)
print("\nDa luu scratch-if/dataset_calendar/dataset_{train,val,test}.parquet")
