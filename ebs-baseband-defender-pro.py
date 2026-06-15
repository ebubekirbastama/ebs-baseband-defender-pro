import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
import re
import subprocess
import threading
import time

class EBSForensicRILAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("EBS Secure RIL & Network Forensic Analyzer")
        self.root.geometry("1050x680")
        self.root.minsize(950, 600)
        
        # Arka plan ana rengini koyu yap
        self.root.configure(bg="#121214")
        
        # Küresel Değişkenler ve Hafıza
        self.known_cells = {}
        self.is_monitoring = False
        self.log_thread = None
        self.force_cell_thread = None
        
        # --- GELİŞMİŞ REGEX FİLTRELERİ ---
        # 1. Ana Hücre: LTE, MCC, MNC, TAC, CellID(Hex), PCI(Hex), EARFCN(Hex), RSRP, RSRQ, RSSNR
        self.monsc_regex = re.compile(
            r'\^MONSC:\s*([A-Z]+),(\d+),(\d+),(\d+),([0-9A-Fa-f]+),([0-9A-Fa-f]+),([0-9A-Fa-f]+),(-?\d+),(-?\d+),(-?\d+)'
        )
        # 2. Standart Komşu Hücre Filtresi
        self.monnc_regex = re.compile(r'\^MONNC:\s*LTE,(\d+),(\d+),(-?\d+),(-?\d+)')
        
        # 3. YENİ: Huawei Hücre Güncelleme URC Filtresi (Komşu Hücreleri Tetikleyen Payload)
        # Örn: ^LCACELLURC: "0 1 1 1","1 0 1 1",... veya frekans taşıyan varyasyonları
        self.lcacell_regex = re.compile(r'\^LCACELLURC:\s*(.*)')
        
        # 4. Çağrı ve SMS Yakalayıcılar
        self.clip_regex = re.compile(r'\+CLIP:\s*"([^"]+)"')
        self.call_tracker_regex = re.compile(r'GsmCallTracker:.*number=([+0-9]+)')
        self.call_state_regex = re.compile(r'GsmCallTracker:.*Phone\.State\.([A-Z]+)')
        self.sms_handler_regex = re.compile(r'InboundSmsHandler:\s*(.*)')
        
        # UI Stilini ve Modern Dark Temayı Başlat
        self.setup_dark_styles()
        self.create_widgets()
        
    def setup_dark_styles(self):
        self.style = ttk.Style()
        self.style.theme_use("clam")
        
        # Genel Koyu Tema Ayarları
        self.style.configure(".", background="#121214", fieldbackground="#121214", foreground="#E3E3E6")
        self.style.configure("TFrame", background="#121214")
        self.style.configure("TLabelframe", background="#1A1A1E", foreground="#00ADB5", bordercolor="#2D2D34", borderwidth=1)
        self.style.configure("TLabelframe.Label", background="#1A1A1E", foreground="#00ADB5", font=("Helvetica", 10, "bold"))
        
        self.style.configure("TLabel", background="#121214", foreground="#E3E3E6")
        
        # Sekme (Notebook) Tasarımı
        self.style.configure("TNotebook", background="#121214", borderwidth=0)
        self.style.configure("TNotebook.Tab", background="#1A1A1E", foreground="#A0A0A5", padding=[15, 6], font=("Helvetica", 10, "bold"), borderwidth=0)
        self.style.map("TNotebook.Tab",
            background=[("selected", "#00ADB5"), ("active", "#2D2D34")],
            foreground=[("selected", "#FFFFFF"), ("active", "#FFFFFF")]
        )
        
        # Buton Tasarımı
        self.style.configure("TButton", background="#2D2D34", foreground="#FFFFFF", borderwidth=0, padding=8, font=("Helvetica", 10, "bold"))
        self.style.map("TButton",
            background=[("active", "#00ADB5"), ("disabled", "#1A1A1E")],
            foreground=[("active", "#FFFFFF"), ("disabled", "#555555")]
        )
        
        # Progressbar
        self.style.configure("TProgressbar", thickness=12, troughcolor="#1A1A1E", background="#00ADB5", borderwidth=0)
        
        # Tablo Tasarımı (Treeview Dark)
        self.style.configure("Treeview", background="#1A1A1E", fieldbackground="#1A1A1E", foreground="#E3E3E6", rowheight=28, borderwidth=0, font=("Helvetica", 10))
        self.style.configure("Treeview.Heading", background="#2D2D34", foreground="#00ADB5", font=("Helvetica", 10, "bold"), borderwidth=0, padding=5)
        self.style.map("Treeview", background=[("selected", "#00ADB5")], foreground=[("selected", "#FFFFFF")])
        self.style.map("Treeview.Heading", background=[("active", "#00ADB5")], foreground=[("active", "#FFFFFF")])

    def create_widgets(self):
        # Üst Kontrol Paneli
        top_panel = ttk.Frame(self.root, padding=15)
        top_panel.pack(fill=tk.X)
        
        self.btn_toggle = ttk.Button(top_panel, text="Canlı İzlemeyi Başlat", command=self.toggle_monitoring, width=22)
        self.btn_toggle.pack(side=tk.LEFT, padx=5)
        
        btn_boost = ttk.Button(top_panel, text="⚡ Sinyali Güçlendir / Yenile", command=self.trigger_signal_boost, width=25)
        btn_boost.pack(side=tk.LEFT, padx=5)
        
        self.lbl_status = tk.Label(top_panel, text="Durum: Bağlantı Bekleniyor...", bg="#121214", fg="#FF9F1C", font=("Helvetica", 10, "bold"))
        self.lbl_status.pack(side=tk.RIGHT, padx=10)
        
        # Sekmeli Yapı
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        self.tab1 = ttk.Frame(self.notebook, padding=15)
        self.tab2 = ttk.Frame(self.notebook, padding=15)
        self.tab3 = ttk.Frame(self.notebook, padding=15)
        self.tab4 = ttk.Frame(self.notebook, padding=15)
        
        self.notebook.add(self.tab1, text="  Canlı Şebeke Röntgeni  ")
        self.notebook.add(self.tab2, text="  Komşu Hücre İzleyici  ")
        self.notebook.add(self.tab3, text="  Siber Güvenlik & Alarm  ")
        self.notebook.add(self.tab4, text="  Adli Günlük Akışı  ")
        
        self.setup_tab1_network()
        self.setup_tab2_neighbors()
        self.setup_tab3_security()
        self.setup_tab4_console()

    def setup_tab1_network(self):
        card_frame = ttk.LabelFrame(self.tab1, text=" Güncel Hücresel İstasyon Parametreleri ", padding=15)
        card_frame.pack(fill=tk.X, pady=5)
        
        labels = [
            ("Ağ Teknolojisi:", "lbl_tech", "Bilinmiyor"),
            ("Operatör Kodu (MCC-MNC):", "lbl_operator", "Bilinmiyor"),
            ("Takip Alan Kodu (TAC):", "lbl_tac", "-"),
            ("Ana Hücre Kimliği (Cell ID):", "lbl_cellid", "-"),
            ("Fiziksel Hücre Kimliği (PCI):", "lbl_pci", "-"),
            ("Çalışma Frekansı (EARFCN):", "lbl_earfcn", "-")
        ]
        
        for i, (text, attr_name, default) in enumerate(labels):
            lbl_title = tk.Label(card_frame, text=text, font=("Helvetica", 10, "bold"), bg="#1A1A1E", fg="#A0A0A5")
            lbl_title.grid(row=i, column=0, sticky=tk.W, pady=6, padx=10)
            
            lbl_val = tk.Label(card_frame, text=default, font=("Helvetica", 10, "bold"), bg="#1A1A1E", fg="#FFFFFF")
            lbl_val.grid(row=i, column=1, sticky=tk.W, pady=6, padx=10)
            setattr(self, attr_name, lbl_val)
            
        signal_frame = ttk.LabelFrame(self.tab1, text=" Sinyal Metrikleri ve Seviyeleri ", padding=15)
        signal_frame.pack(fill=tk.X, pady=15)

        lbl_rsrp_title = tk.Label(signal_frame, text="Sinyal Gücü (RSRP):", font=("Helvetica", 10, "bold"), bg="#1A1A1E", fg="#A0A0A5")
        lbl_rsrp_title.grid(row=0, column=0, sticky=tk.W, pady=10, padx=10)
        
        self.progress_rsrp = ttk.Progressbar(signal_frame, length=400, mode='determinate')
        self.progress_rsrp.grid(row=0, column=1, sticky=tk.W, pady=10, padx=10)
        self.lbl_rsrp_txt = tk.Label(signal_frame, text="- dBm", font=("Helvetica", 10, "bold"), bg="#1A1A1E", fg="#00ADB5")
        self.lbl_rsrp_txt.grid(row=0, column=2, sticky=tk.W, padx=5)

        lbl_rssnr_title = tk.Label(signal_frame, text="Sinyal Kalitesi (RSSNR):", font=("Helvetica", 10, "bold"), bg="#1A1A1E", fg="#A0A0A5")
        lbl_rssnr_title.grid(row=1, column=0, sticky=tk.W, pady=10, padx=10)
        
        self.progress_rssnr = ttk.Progressbar(signal_frame, length=400, mode='determinate')
        self.progress_rssnr.grid(row=1, column=1, sticky=tk.W, pady=10, padx=10)
        self.lbl_rssnr_txt = tk.Label(signal_frame, text="- dB", font=("Helvetica", 10, "bold"), bg="#1A1A1E", fg="#00ADB5")
        self.lbl_rssnr_txt.grid(row=1, column=2, sticky=tk.W, padx=5)

    def setup_tab2_neighbors(self):
        lbl_desc = tk.Label(self.tab2, text="Cihazın Havada Dinlediği Komşu Baz İstasyonları (Canlı Tablo)", font=("Helvetica", 10, "italic"), bg="#121214", fg="#A0A0A5")
        lbl_desc.pack(anchor=tk.W, pady=5)
        
        columns = ("frequency", "pci", "rsrp", "rsrq")
        self.tree_neighbors = ttk.Treeview(self.tab2, columns=columns, show="headings")
        self.tree_neighbors.heading("frequency", text="Frekans (EARFCN)")
        self.tree_neighbors.heading("pci", text="Fiziksel Kimlik (PCI)")
        self.tree_neighbors.heading("rsrp", text="Sinyal Gücü (RSRP)")
        self.tree_neighbors.heading("rsrq", text="Sinyal Kalitesi (RSRQ)")
        
        self.tree_neighbors.column("frequency", width=150, anchor=tk.CENTER)
        self.tree_neighbors.column("pci", width=150, anchor=tk.CENTER)
        self.tree_neighbors.column("rsrp", width=150, anchor=tk.CENTER)
        self.tree_neighbors.column("rsrq", width=150, anchor=tk.CENTER)
        
        scrollbar = ttk.Scrollbar(self.tab2, orient=tk.VERTICAL, command=self.tree_neighbors.yview)
        self.tree_neighbors.configure(yscrollcommand=scrollbar.set)
        
        self.tree_neighbors.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def setup_tab3_security(self):
        left_frame = ttk.LabelFrame(self.tab3, text=" Hat Hareketleri İzleyici (Arama & SMS) ", padding=15)
        left_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        self.lbl_call_status = tk.Label(left_frame, text="Hat Durumu: BOŞTA (IDLE)", font=("Helvetica", 11, "bold"), bg="#1A1A1E", fg="#2ECC71")
        self.lbl_call_status.pack(anchor=tk.W, pady=5)
        
        self.lbl_caller_id = tk.Label(left_frame, text="Aktif Telefon Numarası: Bulunmuyor", font=("Helvetica", 10), bg="#1A1A1E", fg="#E3E3E6")
        self.lbl_caller_id.pack(anchor=tk.W, pady=5)
        
        lbl_sms_t = tk.Label(left_frame, text="Son SMS / Protokol Servis Logları:", font=("Helvetica", 10, "bold"), bg="#1A1A1E", fg="#00ADB5")
        lbl_sms_t.pack(anchor=tk.W, pady=10)
        
        self.txt_sms_log = scrolledtext.ScrolledText(left_frame, height=12, width=45, font=("Courier New", 10), bg="#121214", fg="#E3E3E6", insertbackground="white", bd=0)
        self.txt_sms_log.pack(fill=tk.BOTH, expand=True)

        right_frame = ttk.LabelFrame(self.tab3, text=" Adli & Siber Güvenlik Alarmları ", padding=15)
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        self.led_data_stall = tk.Label(right_frame, text="● VERİ AKIŞI SAĞLIKLI", font=("Helvetica", 11, "bold"), bg="#1A1A1E", fg="#2ECC71")
        self.led_data_stall.pack(anchor=tk.W, pady=15)
        
        self.led_mitm_alert = tk.Label(right_frame, text="● FREKANS DOĞRULAMASI: GÜVENLİ", font=("Helvetica", 11, "bold"), bg="#1A1A1E", fg="#2ECC71")
        self.led_mitm_alert.pack(anchor=tk.W, pady=15)
        
        self.lbl_mitm_desc = tk.Label(right_frame, text="İstasyon sahteciliği veya ani frekans/PCI sapması tespit edilmedi.", font=("Helvetica", 9), bg="#1A1A1E", fg="#A0A0A5", wraplength=350, justify=tk.LEFT)
        self.lbl_mitm_desc.pack(anchor=tk.W, padx=15)

    def setup_tab4_console(self):
        lbl_desc = tk.Label(self.tab4, text="Filtrelenmiş Ham RIL & Modem Günlük Akışı (Adli İnceleme Konsolu)", font=("Helvetica", 10, "bold"), bg="#121214", fg="#00ADB5")
        lbl_desc.pack(anchor=tk.W, pady=5)
        
        self.txt_console = scrolledtext.ScrolledText(self.tab4, font=("Courier New", 9), bg="#141416", fg="#00FF66", insertbackground="white", bd=0)
        self.txt_console.pack(fill=tk.BOTH, expand=True)

    # --- KOD LOGİĞİ VE İZLEME MOTORU ---

    def toggle_monitoring(self):
        if not self.is_monitoring:
            self.is_monitoring = True
            self.btn_toggle.config(text="İzlemeyi Durdur")
            self.lbl_status.config(text="Durum: Loglar Dinleniyor...", fg="#2ECC71")
            
            # Ana log okuyucu thread'i başlat
            self.log_thread = threading.Thread(target=self.stream_adb_logs, daemon=True)
            self.log_thread.start()
            
            # YENİ: Hücre taramalarını zorlayan arka plan tetikleyici thread'i başlat
            self.force_cell_thread = threading.Thread(target=self.force_cell_updates, daemon=True)
            self.force_cell_thread.start()
        else:
            self.is_monitoring = False
            self.btn_toggle.config(text="Canlı İzlemeyi Başlat")
            self.lbl_status.config(text="Durum: Durduruldu.", fg="#E74C3C")

    def force_cell_updates(self):
        """ Modemin hücre tarama listesini doldurması için arka planda Android'i sürekli dürter """
        while self.is_monitoring:
            try:
                # Android TelephonyManager üzerinden hücre bilgisini tazelemeye zorlar
                subprocess.run(["adb", "shell", "telephony", "request-cell-info-update"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                # Alternatif olarak modem dump komutunu çağırarak hücre logu düşürürüz
                subprocess.run(["adb", "shell", "dumpsys", "telephony.registry"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except:
                pass
            time.sleep(3) # Her 3 saniyede bir tetikle

    def stream_adb_logs(self):
        cmd = ["adb", "logcat", "-b", "radio", "-b", "main", "-v", "time"]
        try:
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="ignore")
            for line in iter(process.stdout.readline, ''):
                if not self.is_monitoring:
                    process.terminate()
                    break
                self.parse_and_update_ui(line)
            process.stdout.close()
        except Exception as e:
            self.is_monitoring = False
            self.root.after(0, lambda: messagebox.showerror("Hata", f"ADB bağlantısı başarısız oldu:\n{e}"))
            self.btn_toggle.config(text="Canlı İzlemeyi Başlat")
            self.lbl_status.config(text="Durum: Bağlantı Hatası", fg="#E74C3C")

    def parse_and_update_ui(self, line):
        # 1. ANA KULE ANALİZİ
        if "^MONSC:" in line:
            match = self.monsc_regex.search(line)
            if match:
                tech, mcc, mnc, toc, cell_id_hex, pci_hex, earfcn_hex, rsrp, rsrq, rssnr = match.groups()
                
                cell_id_dec = int(cell_id_hex, 16)
                pci_dec = int(pci_hex, 16)
                earfcn_dec = int(earfcn_hex, 16)
                rsrp_val = int(rsrp)
                sub_rssnr = int(rssnr)
                
                if cell_id_dec in self.known_cells:
                    old_pci, old_earfcn = self.known_cells[cell_id_dec]
                    if old_pci != pci_dec or old_earfcn != earfcn_dec:
                        self.root.after(0, self.trigger_mitm_alarm, cell_id_dec, old_earfcn, earfcn_dec)
                else:
                    self.known_cells[cell_id_dec] = (pci_dec, earfcn_dec)

                self.root.after(0, lambda: self.lbl_tech.config(text=tech))
                self.root.after(0, lambda: self.lbl_operator.config(text=f"{mcc}-{mnc} (Vodafone TR vb.)" if mnc=="02" else f"{mcc}-{mnc}"))
                self.root.after(0, lambda: self.lbl_tac.config(text=toc))
                self.root.after(0, lambda: self.lbl_cellid.config(text=f"{cell_id_dec} (Hex: {cell_id_hex})"))
                self.root.after(0, lambda: self.lbl_pci.config(text=str(pci_dec)))
                self.root.after(0, lambda: self.lbl_earfcn.config(text=str(earfcn_dec)))
                
                rsrp_perc = max(0, min(100, int((rsrp_val + 140) * 1.04)))
                rssnr_perc = max(0, min(100, int((sub_rssnr * 3.3))))
                
                self.root.after(0, lambda: self.progress_rsrp.config(value=rsrp_perc))
                self.root.after(0, lambda: self.lbl_rsrp_txt.config(text=f"{rsrp_val} dBm"))
                self.root.after(0, lambda: self.progress_rssnr.config(value=rssnr_perc))
                self.root.after(0, lambda: self.lbl_rssnr_txt.config(text=f"{sub_rssnr} dB"))
                
                self.root.after(0, self.append_to_console, f"[Serving Cell] {tech} -> CellID: {cell_id_dec}, RSRP: {rsrp_val}\n")

        # 2. STANDART KOMŞU HÜCRE TAKİBİ
        elif "^MONNC:" in line:
            match = self.monnc_regex.search(line)
            if match:
                earfcn, pci, rsrp, rsrq = match.groups()
                self.root.after(0, self.update_neighbor_table, earfcn, pci, rsrp, rsrq)

        # 3. YENİ: HUAWEI / HISILICON ÖZEL KOMŞU HÜCRE PAYLOAD PARSER (^LCACELLURC)
        elif "^LCACELLURC:" in line:
            match = self.lcacell_regex.search(line)
            if match:
                raw_payload = match.group(1)
                # Tırnak içindeki her bir hücre verisini ayıkla. Örn: "0 1 1 1" veya frekans/pci barındıran blokları
                cells_data = re.findall(r'"([^"]+)"', raw_payload)
                for cell in cells_data:
                    parts = cell.split()
                    # Eğer dönen veri şablondan büyükse ve geçerli sinyal/frekans metrikleri içeriyorsa
                    if len(parts) >= 4 and parts[1] != "0":
                        # Huawei RIL mimarisindeki parametre dizilimine göre map et (index, earfcn, pci, rsrp)
                        idx, earfcn, pci, rsrp = parts[0], parts[1], parts[2], parts[3]
                        # Log sinyal değerleri genelde negatif veya raw gelir, normalize et
                        try:
                            rsrp_val = int(rsrp)
                            if rsrp_val > 0: rsrp_val = -rsrp_val # Negatife sabitle
                            self.root.after(0, self.update_neighbor_table, earfcn, pci, f"{rsrp_val}", "-")
                        except:
                            pass

        # 4. ÇAĞRI VE NUMARA YAKALAMA
        elif "+CLIP:" in line or "GsmCallTracker" in line:
            match_num = self.clip_regex.search(line) or self.call_tracker_regex.search(line)
            if match_num:
                num = match_num.group(1)
                self.root.after(0, lambda: self.lbl_caller_id.config(text=f"Aktif Telefon Numarası: {num}", font=("Helvetica", 10, "bold")))
            
            match_state = self.call_state_regex.search(line)
            if match_state:
                state = match_state.group(1)
                color = "#2ECC71" if state == "IDLE" else "#E74C3C"
                txt = "BOŞTA (IDLE)" if state == "IDLE" else ("ÇALIYOR (RINGING)" if state == "RINGING" else "KONUŞMA AKTİF (OFFHOOK)")
                self.root.after(0, lambda: self.lbl_call_status.config(text=f"Hat Durumu: {txt}", fg=color))

        # 5. SMS & GİZLİ PROTOKOL PAKETLERİ
        elif "InboundSmsHandler" in line:
            match_sms = self.sms_handler_regex.search(line)
            if match_sms:
                sms_detail = match_sms.group(1)
                self.root.after(0, lambda: self.txt_sms_log.insert(tk.END, f"{sms_detail}\n"))
                self.root.after(0, lambda: self.txt_sms_log.see(tk.END))

        # 6. DATA STALL / ŞEBEKE ENGELİ DETECT
        elif "data-stall" in line:
            self.root.after(0, lambda: self.led_data_stall.config(text="● OLASI JAMMER / VERİ SIKIŞMASI (Data Stall)!", fg="#E74C3C"))
            self.root.after(0, self.append_to_console, "[⚠️ ADLİ UYARI] Modem üzerinde Data Stall hatası meydana geldi!\n")

    def update_neighbor_table(self, earfcn, pci, rsrp, rsq):
        # Tabloda mükerrer (aynı PCI'ya sahip) kayıt oluşmasını engelle, varsa güncelle
        found = False
        for item in self.tree_neighbors.get_children():
            values = self.tree_neighbors.item(item, 'values')
            if values[1] == str(pci):
                self.tree_neighbors.item(item, values=(earfcn, pci, f"{rsrp} dBm", f"{rsq} dB" if rsq != "-" else "-"))
                found = True
                break
        if not found:
            self.tree_neighbors.insert("", tk.END, values=(earfcn, pci, f"{rsrp} dBm", f"{rsq} dB" if rsq != "-" else "-"))

    def trigger_mitm_alarm(self, cell_id, old_f, new_f):
        self.led_mitm_alert.config(text="● FREKANS MANİPÜLASYONU / SAHTE KULE RİSKİ!", fg="#E74C3C")
        desc = f"🚨 UYARI: Cell ID {cell_id} için çalışma frekansı değişti!\nEski Frekans: {old_f}\nYeni Frekans: {new_f}\nCihaz bir Man-in-the-Middle (IMSI Catcher) saldırısına maruz kalıyor olabilir."
        self.lbl_mitm_desc.config(text=desc, fg="#E74C3C")

    def append_to_console(self, text):
        self.txt_console.insert(tk.END, text)
        self.txt_console.see(tk.END)

    def trigger_signal_boost(self):
        def run_boost():
            try:
                self.append_to_console("[*] Hücresel veri resetlenerek anten optimizasyonu tetikleniyor...\n")
                subprocess.run(["adb", "shell", "svc", "data", "disable"], check=True)
                time.sleep(1.5)
                subprocess.run(["adb", "shell", "svc", "data", "enable"], check=True)
                
                subprocess.run(["adb", "shell", "dumpsys", "deviceidle", "whitelist", "+com.android.phone"], check=True)
                self.append_to_console("[+] Anten agresiflik modu devrede. Logları izleyin.\n")
            except Exception as e:
                self.append_to_console(f"[-] Optimizasyon tetiklenemedi: {e}\n")
                
        threading.Thread(target=run_boost, daemon=True).start()

if __name__ == "__main__":
    root = tk.Tk()
    app = EBSForensicRILAnalyzerApp(root)
    root.mainloop()
