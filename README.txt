Purpose: Detects network traffic anomalies using k-Means clustering. While manual rules block known threats, the system leverages unsupervised machine learning to identify packets that deviate from normal traffic patterns.

- Detects anomalies (using already written rules and k-Means clustering) based on: 
    - Packet size 
    - Port 
    - Type of protocol (TCP,UDP,ICMP)

- Simulates both normal and attack traffic 
- Live visualalization of blocked vs allowed packets 

requirements: 
numpy
scikit-learn
matplotlib
joblib