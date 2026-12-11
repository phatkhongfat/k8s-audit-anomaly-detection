#!/usr/bin/env python3
# generate-xc-schedule.py — sinh lich "no" kich ban tan cong cho giai doan
# cross-cluster 07-08/12 tren cum k3d "xc" (muc 3.4, 532-540 cua
# phuong_an_thu_log.md): khoang 10 lan tong, ~2 lan/kich ban (s1-s5), de so
# sanh truc tiep voi breakdown theo scenario cua giai doan TEST tren "lab".
# Dung chung logic business/off-hours voi generate-test-schedule.py.
import datetime as dt
import random
import sys

VN = dt.timezone(dt.timedelta(hours=7))
MARGIN = 15  # phut

START = dt.datetime(2026, 12, 7, 13, 10, 0, tzinfo=dt.timezone.utc)
END = dt.datetime(2026, 12, 8, 23, 59, 59, tzinfo=dt.timezone.utc)


def is_business_safe(t):
    if t.weekday() >= 5:
        return False
    hm = t.hour * 60 + t.minute
    if 8 * 60 + 30 + MARGIN <= hm < 12 * 60 - MARGIN:
        return True
    if 13 * 60 + 30 + MARGIN <= hm < 18 * 60 - MARGIN:
        return True
    return False


def is_offhours_safe(t):
    if t.weekday() >= 5:
        return True
    hm = t.hour * 60 + t.minute
    for b in (8 * 60 + 30, 12 * 60, 13 * 60 + 30, 18 * 60):
        if abs(hm - b) < MARGIN:
            return False
    in_biz = (8 * 60 + 30 <= hm < 12 * 60) or (13 * 60 + 30 <= hm < 18 * 60)
    return not in_biz


def random_time(predicate, max_tries=5000):
    span = int((END - START).total_seconds())
    for _ in range(max_tries):
        t_utc = START + dt.timedelta(seconds=random.randint(0, span))
        t = t_utc.astimezone(VN)
        if predicate(t):
            return t
    raise RuntimeError("khong tim duoc thoi diem hop le")


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 20261207
    random.seed(seed)

    schedule = []
    for scenario in ("s1", "s2", "s3", "s4"):
        n = 2
        for _ in range(n):
            if random.random() < (2.0 / 3.0):
                t = random_time(is_business_safe)
            else:
                t = random_time(is_offhours_safe)
            speed = random.choices(["fast", "slow"], weights=[70, 30])[0] if scenario != "s4" else "-"
            schedule.append((t, scenario, speed))

    n5 = 2
    for _ in range(n5):
        t = random_time(is_offhours_safe)
        schedule.append((t, "s5", "-"))

    schedule.sort(key=lambda x: x[0])

    for t, scenario, speed in schedule:
        t_utc = t.astimezone(dt.timezone.utc)
        print(f"{t_utc.strftime('%Y-%m-%dT%H:%M:%SZ')}\t{scenario}\t{speed}\t{t.strftime('%a %Y-%m-%d %H:%M')}(VN)")

    counts = {}
    for _, scenario, _ in schedule:
        counts[scenario] = counts.get(scenario, 0) + 1
    print(f"# TONG: {len(schedule)} lan chay -- {counts}", file=sys.stderr)


if __name__ == "__main__":
    main()
