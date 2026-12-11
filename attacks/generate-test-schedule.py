#!/usr/bin/env python3
# generate-test-schedule.py — sinh lịch "nổ" kịch bản tấn công ngẫu nhiên
# cho giai đoạn TEST 01/12-05/12 (muc 7.2, 10 cua phuong_an_thu_log.md):
# s1-s4 moi kich ban 6-8 lan (2/3 gio hanh chinh UTC+7, 1/3 ngoai gio),
# s5 6-8 lan LUON ngoai gio (tu check is_off_hours() trong common.py).
# Them bien margin 15 phut quanh ranh gioi gio hanh chinh de hap thu do
# tre poll cua cron (5 phut) + thoi gian build docker, tranh viec s5/phan
# ngoai-gio bi script tu choi chay vi lech qua ranh gioi luc thuc thi.
import datetime as dt
import random
import sys

VN = dt.timezone(dt.timedelta(hours=7))
MARGIN = 15  # phut

START = dt.datetime(2026, 12, 1, 0, 0, 0, tzinfo=VN)
END = dt.datetime(2026, 12, 5, 23, 59, 59, tzinfo=VN)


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
        t = START + dt.timedelta(seconds=random.randint(0, span))
        if predicate(t):
            return t
    raise RuntimeError("khong tim duoc thoi diem hop le")


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 20261124
    random.seed(seed)

    schedule = []
    for scenario in ("s1", "s2", "s3", "s4"):
        n = random.randint(6, 8)
        for _ in range(n):
            if random.random() < (2.0 / 3.0):
                t = random_time(is_business_safe)
            else:
                t = random_time(is_offhours_safe)
            speed = random.choices(["fast", "slow"], weights=[70, 30])[0] if scenario != "s4" else "-"
            schedule.append((t, scenario, speed))

    n5 = random.randint(6, 8)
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
