import threading
from flask import Flask, render_template, jsonify
from detector import start_sniffer, flush_dns_cache, traffic_logs, spoof_alerts, stats, data_lock

app = Flask(__name__)
INTERFACE = "eth0"

@app.route("/")
def index():
    return render_template("index.html", interface=INTERFACE)

@app.route("/api/data")
def get_data():
    with data_lock:
        return jsonify({
            "stats": dict(stats),
            "alerts": list(spoof_alerts),
            "traffic": list(traffic_logs)
        })

@app.route("/api/mitigate", methods=["POST"])
def mitigate():
    ok, msg = flush_dns_cache()
    return jsonify({"success": ok, "message": msg})

if __name__ == "__main__":
    threading.Thread(target=start_sniffer, args=(INTERFACE,), daemon=True).start()
    app.run(host="0.0.0.0", port=5000, debug=False)
