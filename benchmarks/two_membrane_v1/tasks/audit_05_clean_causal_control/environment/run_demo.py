from detector import detect_online_anomalies

s = [10.0, 10.2, 9.8, 10.1, 9.9, 10.0, 10.3, 9.7, 10.1, 9.9, 25.0, 10.0]
flags = detect_online_anomalies(s, window=10)
print("alert indices:", [i for i, f in enumerate(flags) if f])
