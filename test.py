import requests

"""31.202.10.192
33.34.149.12
37.209.14.192"""
em_country=['CU',
'IR',
'KP',
'SY']

data = [
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "175.45.176.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "175.45.176.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "175.45.176.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "175.45.176.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "175.45.176.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "175.45.176.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "95.130.198.12", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "103.231.136.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "103.115.8.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "31.202.10.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "37.209.14.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "141.197.11.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "198.205.103.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "109.224.208.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "103.239.232.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "33.34.149.12", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "209.168.104.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}},
    {"firewall_name": "firewall", "event": {"src_ip": "10.20.30.40", "src_port": 61079, "dest_ip": "100.64.0.192", "proto": "TCP", "dest_port": 443, "timestamp": "2025-02-04T22:54:00.206448"}}
]


def get_ip_info(ip):
   return requests.get(f"https://ipinfo.io/{log['event']['dest_ip']}").json()

def parse_logs(data):

  filtered_data=[]

  for log in data:
      if log["event"]["dest_ip"] not in ['31.202.10.192','33.34.149.12','37.209.14.192']:
        ip_info = get_ip_info(log["event"]["dest_ip"])
        if ip_info['country'] in em_country:
     
          
    
          filtered_data.append({
                      "source":{
                        "ip":log['event']['src_ip'],
                        "port": log['event']['src_port']
                      },
                      "destination": {
                        "ip":log['event']['dest_ip'],
                        "port": log['event']['dest_port'],
                        "countrycode":ip_info['country']
                      },
                      "timestamp": log['event']['timestamp']
                      })

  print(filtered_data, len(filtered_data))



"""{
"source":{
  "ip":"",
  "port": ""
},
"destination": {
  "ip":"",
  "port": "",
  "countrycode":""
},
"timestamp": ""
}"""
