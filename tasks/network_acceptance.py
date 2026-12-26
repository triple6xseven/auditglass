"""Own-host socket metadata acceptance: create known local TCP/UDP endpoints.

The executable may see OS connection metadata; the resulting receipt contains
only controlled fixture observations, no unrelated socket rows or process IDs.
"""
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

exe=pathlib.Path(sys.argv[1]).resolve(strict=True)
output=pathlib.Path(sys.argv[2])
def require(condition,message):
    if not condition: raise SystemExit(message)
with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener, socket.socket(socket.AF_INET,socket.SOCK_STREAM) as client, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
    listener.bind(("127.0.0.1",0));listener.listen(1)
    client.connect(listener.getsockname())
    peer,_=listener.accept()
    try:
        udp.bind(("127.0.0.1",0))
        start=time.time_ns()//1_000_000
        with tempfile.TemporaryDirectory(prefix="ag-socket-lab-") as directory:
            dns=pathlib.Path(directory)/"dns.json"
            dns.write_text(json.dumps({"schema":1,"records":[
                {"ip":"127.0.0.1","domain":"one.example.test","observed_at_unix_ms":start},
                {"ip":"127.0.0.1","domain":"two.example.test","observed_at_unix_ms":start},
            ]}),encoding="utf-8")
            denied=subprocess.run([str(exe)],capture_output=True,timeout=10)
            require(denied.returncode!=0 and not denied.stdout,"missing own-host consent accepted")
            result=subprocess.run([str(exe),"--i-own-host","--dns",str(dns)],capture_output=True,timeout=10)
            require(result.returncode==0,"own-host connection table unavailable")
            data=json.loads(result.stdout)
            snap=data["snapshot"]
            stamp=snap["observed_at_unix_ms"]
            require(start<=stamp<=time.time_ns()//1_000_000+1000,"timestamp not within observed sample window")
            own_tcp=any(row["protocol"].lower()=="tcp" and row["local_ip"]=="127.0.0.1" and row["local_port"]==client.getsockname()[1] and row["remote_ip"]=="127.0.0.1" and row["remote_port"]==listener.getsockname()[1] for row in snap["rows"])
            own_udp=any(row["protocol"].lower()=="udp" and row["local_ip"]=="127.0.0.1" and row["local_port"]==udp.getsockname()[1] and row["remote_ip"] is None and row["remote_port"] is None for row in snap["rows"])
            ambiguous=any(e["remote_ip"]=="127.0.0.1" and e["state"]=="ambiguous" for e in data["dns_evidence"])
            require(own_tcp and own_udp and ambiguous,"controlled TCP/UDP or ambiguous DNS witness missing")
    finally: peer.close()
receipt={"schema":1,"fixture_tcp_endpoints_observed":True,"fixture_udp_remote_unknown":True,"dns_same_ip_ambiguous":True,"timestamp_matches_sample":True,"unapproved_snapshot_rejected":True,"unrelated_socket_rows_retained":False}
with output.open("x",encoding="utf-8") as file:
    json.dump(receipt,file,indent=2);file.write("\n")
print("Network acceptance: exact loopback TCP endpoints, unknown UDP remote, ambiguous DNS, observed time")
