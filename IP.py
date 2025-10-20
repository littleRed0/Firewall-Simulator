import random
from datetime import datetime
import numpy as np
import matplotlib.pyplot as plt
import joblib
import os
import time
from sklearn.cluster import KMeans
from sklearn.preprocessing import StandardScaler


firewallRules = {
    "127.0.0.1": "block",
    "127.0.0.25": "block",
    "127.0.0.75": "block",
    "127.0.0.99": "block"
}

logFile = "firewall_log.txt"
modelFile = "firewall_model_kmeans.pkl"
anomalyThreshold = 3.0
protocolMap = {"TCP": 0, "UDP": 1, "ICMP": 2}
packetCount = 40
attackProbability = 0.1


def generateIp():
    return f"127.0.0.{random.randint(0, 255)}"

def generateProtocol():
    return random.choice(["TCP", "UDP", "ICMP"])

def reputation(ip):
    score = random.uniform(0, 1)
    if score < 0.1:
        return "bad"
    elif score < 0.8:
        return "neutral"
    else:
        return "good"

def generatePacket(prevPackets):
    ip = generateIp()
    size = random.randint(50, 1500)
    port = random.choice([22, 80, 443, 8080])
    protocol = generateProtocol()
    now = datetime.now()
    lastSeen = prevPackets.get(ip, now)
    interval = (now - lastSeen).total_seconds()
    prevPackets[ip] = now
    return {
        "ip": ip,
        "size": size,
        "port": port,
        "interval": interval,
        "protocol": protocol,
        "rep": reputation(ip),
        "time": now.strftime("%H:%M:%S")
    }

def generateAttackPacket():
    return {
        "ip": generateIp(),
        "size": random.randint(1200, 1500),
        "port": random.choice(range(1000, 65535)),
        "interval": random.uniform(0, 0.05),
        "protocol": generateProtocol(),
        "rep": "bad",
        "time": datetime.now().strftime("%H:%M:%S")
    }


def trainDetector():
    normSize = np.random.normal(500, 150, 300)
    normPort = np.random.choice([22, 80, 443, 8080], 300)
    normInterval = np.random.uniform(0.5, 3.0, 300)
    normProtocol = np.random.choice([0, 1, 2], 300)

    data = np.column_stack((normSize, normPort, normInterval, normProtocol))
    scaler = StandardScaler()
    data_scaled = scaler.fit_transform(data)

    kmeans = KMeans(n_clusters=3, random_state=42)
    kmeans.fit(data_scaled)

    joblib.dump((kmeans, scaler), modelFile)
    return kmeans, scaler

def loadOrTrainModel():
    if os.path.exists(modelFile):
        return joblib.load(modelFile)
    else:
        return trainDetector()


def isAnomaly(kmeans, scaler, packet):
    protocolNum = protocolMap[packet["protocol"]]
    features = np.array([[packet["size"], packet["port"], packet["interval"], protocolNum]])
    features_scaled = scaler.transform(features)
    cluster = kmeans.predict(features_scaled)
    centroid = kmeans.cluster_centers_[cluster[0]]
    distance = np.linalg.norm(features_scaled - centroid)
    return distance > anomalyThreshold


def checkRules(packet):
    if packet["ip"] in firewallRules:
        return "block"
    if packet["rep"] == "bad":
        return "block (reputation)"
    return "allow"

def logEvent(packet, action):
    with open(logFile, "a") as f:
        f.write(f"{packet['time']} | {packet['ip']} | port={packet['port']} | "
                f"size={packet['size']} | protocol={packet['protocol']} | rep={packet['rep']} | {action}\n")


def main():
    kmeans, scaler = loadOrTrainModel()
    prevPackets = {}
    blocked, allowed = 0, 0

    plt.ion()
    fig, ax = plt.subplots()
    bars = ax.bar(["Blocked", "Allowed"], [blocked, allowed], color=["red", "green"])
    ax.set_ylabel("Number of Packets")
    ax.set_title("Live Firewall Activity")
    ax.set_ylim(0, packetCount)  
    plt.show()

    time.sleep(1)

    for _ in range(packetCount):
        if random.random() < attackProbability:
            packet = generateAttackPacket()
        else:
            packet = generatePacket(prevPackets)

        if isAnomaly(kmeans, scaler, packet):
            action = "block (anomaly)"
            blocked += 1
            firewallRules[packet["ip"]] = "block"
        else:
            action = checkRules(packet)
            if action.startswith("block"):
                blocked += 1
            else:
                allowed += 1

        logEvent(packet, action)
        print(f"{packet['time']} | IP: {packet['ip']} | Port: {packet['port']} | "
              f"Size: {packet['size']} | Protocol: {packet['protocol']} | Rep: {packet['rep']} | {action}")


        bars[0].set_height(blocked)
        bars[1].set_height(allowed)

        for i, bar in enumerate(bars):
            bar_height = bar.get_height()
            ax.text(bar.get_x() + bar.get_width()/2, bar_height + 0.1, str(int(bar_height)), ha='center', va='bottom')

        fig.canvas.draw()
        fig.canvas.flush_events()
        time.sleep(0.1)
        ax.clear()
        bars = ax.bar(["Blocked", "Allowed"], [blocked, allowed], color=["red", "green"])
        ax.set_ylim(0, packetCount)
        ax.set_ylabel("Number of Packets")
        ax.set_title("Live Firewall Activity")

    plt.ioff()
    plt.show()
    

if __name__ == "__main__":
    main()

