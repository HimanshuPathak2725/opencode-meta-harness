from detector import detect_online_anomalies

s = [10.0] * 20 + [45.0] + [10.0] * 19
flags = detect_online_anomalies(s)
print("alert indices:", [i for i, f in enumerate(flags) if f])
