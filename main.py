from sniffers.packet_sniffer import IDS_Sniffer

def main():
    sniffer = IDS_Sniffer(iface=None)  # set iface='eth0' or 'wlan0' if desired
    print("Starting IDS sniffer (CTRL+C to stop) ...")
    try:
        sniffer.start()
    except KeyboardInterrupt:
        print("Stopping...")

if __name__ == "__main__":
    main()
