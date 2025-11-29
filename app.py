import streamlit as st
import pandas as pd

import time
import plotly.graph_objects as go
import plotly.express as px
from scapy.all import sniff, IP, TCP, UDP, ICMP, IPv6
import threading
import datetime
import joblib
from collections import defaultdict, deque
import warnings
warnings.filterwarnings('ignore')

# Global variables
stop_sniffing = False
packet_count = 0
packet_sizes = []
protocols = defaultdict(int)
ports = defaultdict(int)
ip_sources = defaultdict(int)
ip_destinations = defaultdict(int)
connection_stats = defaultdict(lambda: {'count': 0, 'bytes': 0})
recent_packets = deque(maxlen=100)
anomaly_scores = deque(maxlen=100)
timestamps = deque(maxlen=100)
anomaly_threshold = 0.7  # Threshold for anomaly detection

# Load the model and preprocessor
try:
    model = joblib.load('models/anomaly_model.joblib')
    scaler = joblib.load('processed/preprocessor.joblib')
    st.sidebar.success("ML model loaded successfully!")
except Exception as e:
    st.sidebar.error(f"Error loading ML model or preprocessor: {e}")
    model = None
    scaler = None


def extract_features(packet):
    # determine protocol string in a wrapped expression to satisfy line-length
    proto = (
        'tcp' if packet.haslayer('TCP') else
        'udp' if packet.haslayer('UDP') else
        'icmp' if packet.haslayer('ICMP') else
        'other'
    )

    features = {
        'dur': 0,
        'proto': proto,
        'service': 'none',
        'state': 'INT',
        'spkts': 1,
        'dpkts': 1,
        'sbytes': len(packet),
        'dbytes': 0,
        'rate': 0,
        'sttl': packet[IP].ttl if packet.haslayer(IP) else 0,
        'dttl': 0,
        'sload': 0,
        'dload': 0,
        'sloss': 0,
        'dloss': 0,
        'sinpkt': 0,
        'dinpkt': 0,
        'sjit': 0,
        'djit': 0,
        'swin': packet[TCP].window if packet.haslayer(TCP) else 0,
        'stcpb': 0,
        'dtcpb': 0,
        'dwin': 0,
        'tcprtt': 0,
        'synack': 0,
        'ackdat': 0,
        'smean': len(packet),
        'dmean': 0,
        'trans_depth': 0,
        'response_body_len': 0,
        'ct_srv_src': 0,
        'ct_state_ttl': 0,
        'ct_dst_ltm': 0,
        'ct_src_dport_ltm': 0,
        'ct_dst_sport_ltm': 0,
        'ct_dst_src_ltm': 0,
        'is_ftp_login': 0,
        'ct_ftp_cmd': 0,
        'ct_flw_http_mthd': 0,
        'ct_src_ltm': 0,
        'ct_srv_dst': 0,
        'is_sm_ips_ports': 0
    }
    feature_order = [
        'dur', 'proto', 'service', 'state', 'spkts', 'dpkts', 'sbytes', 'dbytes',
        'rate', 'sttl', 'dttl', 'sload', 'dload', 'sloss', 'dloss', 'sinpkt',
        'dinpkt', 'sjit', 'djit', 'swin', 'stcpb', 'dtcpb', 'dwin', 'tcprtt',
        'synack', 'ackdat', 'smean', 'dmean', 'trans_depth', 'response_body_len',
        'ct_srv_src', 'ct_state_ttl', 'ct_dst_ltm', 'ct_src_dport_ltm',
        'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'is_ftp_login', 'ct_ftp_cmd',
        'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst', 'is_sm_ips_ports',
    ]
    return [features[feat] for feat in feature_order]


def detect_anomaly(features):
    if model is None or scaler is None:
        return 0  # No model loaded
    try:
        feature_order = [
            'dur', 'proto', 'service', 'state', 'spkts', 'dpkts', 'sbytes', 'dbytes',
            'rate', 'sttl', 'dttl', 'sload', 'dload', 'sloss', 'dloss', 'sinpkt',
            'dinpkt', 'sjit', 'djit', 'swin', 'stcpb', 'dtcpb', 'dwin', 'tcprtt',
            'synack', 'ackdat', 'smean', 'dmean', 'trans_depth', 'response_body_len',
            'ct_srv_src', 'ct_state_ttl', 'ct_dst_ltm', 'ct_src_dport_ltm',
            'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'is_ftp_login', 'ct_ftp_cmd',
            'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst', 'is_sm_ips_ports',
        ]
        df = pd.DataFrame([features], columns=feature_order)
        scaled_features = scaler.transform(df)
        if hasattr(model, "predict_proba"):
            anomaly_score = model.predict_proba(scaled_features)[0][1]
        else:
            anomaly_score = model.predict(scaled_features)[0]
        return anomaly_score
    except Exception as e:
        print(f"Error in anomaly detection: {e}")
        return 0

def process_packet(packet):
    # only packet_count is reassigned in this function; other containers are mutated
    global packet_count

    packet_count += 1
    packet_size = len(packet)
    packet_sizes.append(packet_size)
    timestamp = datetime.datetime.now()

    src_ip = "Unknown"
    dst_ip = "Unknown"

    if IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = ip_layer.proto

        ip_sources[src_ip] += 1
        ip_destinations[dst_ip] += 1

        if proto == 6:
            protocols['TCP'] += 1
            if TCP in packet:
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                ports[src_port] += 1
                ports[dst_port] += 1
                connection_key = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}"
                connection_stats[connection_key]['count'] += 1
                connection_stats[connection_key]['bytes'] += packet_size
        elif proto == 17:
            protocols['UDP'] += 1
            if UDP in packet:
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                ports[src_port] += 1
                ports[dst_port] += 1
                connection_key = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}"
                connection_stats[connection_key]['count'] += 1
                connection_stats[connection_key]['bytes'] += packet_size
        elif proto == 1:
            protocols['ICMP'] += 1
        else:
            protocols[f'Other ({proto})'] += 1
    elif IPv6 in packet:
        ip_layer = packet[IPv6]
        protocols['IPv6'] += 1
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst

        ip_sources[src_ip] += 1
        ip_destinations[dst_ip] += 1

        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            ports[src_port] += 1
            ports[dst_port] += 1
        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            ports[src_port] += 1
            ports[dst_port] += 1
    else:
        protocols['Other'] += 1

    features = extract_features(packet)
    anomaly_score = detect_anomaly(features)
    
    # Determine protocol for packet info
    if IP in packet or IPv6 in packet:
        if TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"
        elif ICMP in packet:
            protocol = "ICMP"
        elif IPv6 in packet:
            protocol = "IPv6"
        else:
            protocol = "Other"
    else:
        protocol = "Unknown"
        
    packet_info = {
        'timestamp': timestamp,
        'size': packet_size,
        'protocol': protocol,
        'src_ip': src_ip,
        'dst_ip': dst_ip,
        'anomaly_score': anomaly_score,
        'is_anomaly': anomaly_score > anomaly_threshold
    }
    recent_packets.append(packet_info)
    anomaly_scores.append(anomaly_score)
    timestamps.append(timestamp)

def start_sniffing(interface=None):
    global stop_sniffing
    stop_sniffing = False

    def packet_handler(packet):
        if stop_sniffing:
            return True
        process_packet(packet)
        return None

    try:
        if interface is not None and interface != '':
            sniff(iface=interface, prn=packet_handler, store=False, stop_filter=lambda p: stop_sniffing)
        else:
            sniff(prn=packet_handler, store=False, stop_filter=lambda p: stop_sniffing)
    except Exception as e:
        st.sidebar.error(f"An error occurred during sniffing: {e}")

def main():
    st.title("Real-time Network Anomaly Detection")

    st.sidebar.title("Controls")
    st.sidebar.subheader("Network Interface")
    use_auto_detect = st.sidebar.checkbox("Auto-detect interface", value=True)
    interface = None
    if not use_auto_detect:
        interface = st.sidebar.text_input("Interface Name/Index", "")

    sniffing_running = st.sidebar.checkbox("Start Sniffing", value=False)
    global stop_sniffing, packet_count

    sniffer_thread = None

    if sniffing_running and not stop_sniffing:
        stop_sniffing = False
        sniffer_thread = threading.Thread(target=start_sniffing, args=(interface if not use_auto_detect else None,))
        sniffer_thread.daemon = True
        sniffer_thread.start()
        st.sidebar.success("Sniffing started")
    elif not sniffing_running and not stop_sniffing:
        stop_sniffing = True
        st.sidebar.info("Sniffing stopped")

    # Create layout
    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Packets Captured")
        packet_count_placeholder = st.empty()
    with col2:
        st.subheader("Anomaly Status")
        anomaly_status_placeholder = st.empty()

    protocol_chart_placeholder = st.empty()
    port_chart_placeholder = st.empty()
    timeline_chart_placeholder = st.empty()
    
    # Create a section for packet data with a title
    packets_section = st.container()
    with packets_section:
        packet_section_header = st.empty()
        packet_display_option = st.radio(
            "Display packets:", 
            ["All packets", "Anomalies only"], 
            horizontal=True,
            key="packet_display_option"
        )
        packet_table_placeholder = st.empty()
        # Create a placeholder for the info message to prevent it from looping
        anomaly_info_placeholder = st.empty()
    
    update_interval = 1

    while True:
        packet_count_placeholder.metric("Total Packets", packet_count)
        recent_anomalies = sum(1 for p in recent_packets if p.get('is_anomaly', False))
        
        if recent_anomalies > 0:
            anomaly_status_placeholder.error(f"⚠️ {recent_anomalies} Anomalies Detected")
        else:
            anomaly_status_placeholder.success("✅ No Anomalies")

        unique_key = str(packet_count) + "_" + str(time.time())
        
        # Update protocol distribution chart
        if protocols:
            fig_protocols = px.pie(
                values=list(protocols.values()),
                names=list(protocols.keys()),
                title="Protocol Distribution"
            )
            protocol_chart_placeholder.plotly_chart(fig_protocols, width='stretch', key=f"protocol_chart_{unique_key}")
        
        # Update port distribution chart
        if ports:
            top_ports = sorted(ports.items(), key=lambda x: x[1], reverse=True)[:10]
            fig_ports = px.bar(
                x=[f"{p[0]}" for p in top_ports],
                y=[p[1] for p in top_ports],
                title="Top 10 Ports",
                labels={"x": "Port", "y": "Count"}
            )
            port_chart_placeholder.plotly_chart(fig_ports, width='stretch', key=f"port_chart_{unique_key}")
        
        # Update timeline chart
        if timestamps and packet_sizes and anomaly_scores:
            ts_list = list(timestamps)
            anomaly_list = list(anomaly_scores)
            fig = go.Figure()
            fig.add_trace(go.Scatter(
                x=ts_list,
                y=list(packet_sizes[-len(ts_list):]),
                name="Packet Size",
                line=dict(color='blue')
            ))
            fig.add_trace(go.Scatter(
                x=ts_list,
                y=anomaly_list,
                name="Anomaly Score",
                line=dict(color='red'),
                yaxis="y2"
            ))
            fig.add_trace(go.Scatter(
                x=[ts_list[0], ts_list[-1]],
                y=[anomaly_threshold, anomaly_threshold],
                name="Threshold",
                line=dict(color='red', dash='dash'),
                yaxis="y2"
            ))
            
            fig.update_layout(
                title="Packet Timeline",
                xaxis_title="Time",
                yaxis_title="Packet Size (bytes)",
                yaxis2=dict(
                    title="Anomaly Score",
                    tickfont=dict(color="red"),
                    anchor="x",
                    overlaying="y",
                    side="right",
                    range=[0, 1]
                ),
                legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="center", x=0.5)
            )
            timeline_chart_placeholder.plotly_chart(fig, width='stretch', key=f"timeline_chart_{unique_key}")
        
        # Update packet table based on selected display option
        if recent_packets:
            if packet_display_option == "All packets":
                packet_section_header.subheader("Recent Packets")
                packet_df = pd.DataFrame(list(recent_packets))
                
                packet_df['timestamp'] = packet_df['timestamp'].apply(lambda x: x.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3])
                
                display_columns = ['timestamp', 'protocol', 'src_ip', 'dst_ip', 'size', 'anomaly_score']
                display_df = packet_df[display_columns].tail(10)
                
                packet_table_placeholder.dataframe(display_df, width='stretch')
                
                # Use the placeholder for the info message
                if 'is_anomaly' in packet_df.columns and packet_df['is_anomaly'].any():
                    anomaly_info_placeholder.info("⚠️ Some packets have anomaly scores above threshold (highlighted in the anomalies tab)")
                else:
                    # Clear the placeholder if there are no anomalies
                    anomaly_info_placeholder.empty()
                
            else:  # "Anomalies only"
                # Clear the info placeholder when not on the "All packets" tab
                anomaly_info_placeholder.empty()
                anomalous_packets = [p for p in recent_packets if p.get('is_anomaly', False)]
                if anomalous_packets:
                    packet_section_header.subheader("⚠️ Detected Anomalies")
                    anomaly_df = pd.DataFrame(anomalous_packets)
                    anomaly_df['timestamp'] = anomaly_df['timestamp'].apply(lambda x: x.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3])
                    packet_table_placeholder.dataframe(
                        anomaly_df[['timestamp', 'protocol', 'src_ip', 'dst_ip', 'size', 'anomaly_score']].tail(10),
                        width='stretch'
                    )
                else:
                    packet_section_header.subheader("No Anomalies Detected")
                    packet_table_placeholder.info("No anomalous packets have been detected yet.")
        
        if not sniffing_running:
            st.info("Sniffing is not active. Start sniffing to see live data.")
            break
            
        time.sleep(update_interval)

if __name__ == "__main__":
    main()


#streamlit run app.py