# EBS Baseband Defender Pro v3.0 🛡️📡
### Advanced Android RIL & Huawei/HiSilicon Network Forensic Analyzer

[![Python Version](https://img.shields.io/badge/Python-3.10+-blue.svg?style=for-the-badge&logo=python)](https://www.python.org/)
[![SecOps](https://img.shields.io/badge/SecOps-Forensic-red.svg?style=for-the-badge)](https://github.com/)
[![License](https://img.shields.io/badge/License-MIT-green.svg?style=for-the-badge)](https://opensource.org/licenses/MIT)

**EBS Baseband Defender Pro**, Android cihazların hücresel şebeke katmanını (Radio Interface Layer - RIL) tabandan gelen log buffer'ları üzerinden canlı olarak analiz eden, adli bilişim (forensic) ve siber güvenlik odaklı bir masaüstü yazılımıdır. 

Standart Android kancalarının yanı sıra, özellikle **Huawei/HiSilicon** modem mimarilerine ait ham AT komut ve asenkron bildirim çıktılarını (`^MONSC`, `^MONNC`, `^LCACELLURC`) gerçek zamanlı ayrıştırarak sahte baz istasyonlarını (IMSI Catcher), Man-in-the-Middle (MitM) saldırılarını ve şebeke manipülasyonlarını tespit eder.

---

## 🚀 Özellikler (Features)

* **Canlı Şebeke Röntgeni:** Bağlı olunan ana kulenin Cell ID, PCI, Frekans (EARFCN), TAC ve Operatör parametrelerini Hexadecimal'den Decimal'e anlık çevirerek gösterir.
* **Gelişmiş Komşu Hücre İzleyici:** Standart `^MONNC` verilerinin yanı sıra Huawei chipsetli cihazların tescilli `^LCACELLURC` (Cell Update) paketlerini de çözümleyerek donanım kısıtlamalarını aşar ve çevredeki tüm kuleleri listeler.
* **Siber Güvenlik & IMSI Catcher Avcısı:** Hücre kimliklerini ve kule frekanslarını hafızada analiz ederek şüpheli frekans/PCI sapmalarını ve istasyon taklitlerini (MitM) otomatik algılar, alarm verir.
* **Arama & SMS Trafiği İzleyici:** Hat durumunu (`RINGING`, `OFFHOOK`, `IDLE`), arayan numarayı (`+CLIP`) ve arka plandaki SMS protokol hareketlerini (Type-0 / Sessiz SMS dahil) izler.
* **Jammer & Sıkışma Algılama:** Sinyal var gibi göründüğü halde veri akışının kesildiği durumları (`data-stall`) yakalayarak olası sinyal kesici (Jammer) varlığını raporlar.
* **⚡ Anten Optimizasyon Tetikleyicisi:** ADB katmanı üzerinden batarya optimizasyonlarını delerek hücresel modemi agresif kule arama moduna zorlar ve `request-cell-info-update` çekirdeği ile donanımı sürekli taramaya iter.

---

## 📸 Ekran Görüntüleri & Arayüz (UI Design)

Yazılım, siber güvenlik operasyon merkezlerindeki (SOC) premium araçlar baz alınarak **Modern Dark Tema** mimarisiyle tasarlanmıştır:

* **Ana Panel:** Canlı şebeke sinyal metrikleri (RSRP/RSSNR) ve kule bilgileri.
* **Komşu Hücreler:** Dinamik olarak güncellenen, mükerrer kayıtları engelleyen canlı tablo.
* **Adli Konsol:** Siyah arka plan üzerine Matrix Yeşili (`#00FF66`) akan ham modem günlükleri.

---

## 🛠️ Kurulum ve Gereksinimler (Requirements)

Programın çalışabilmesi için bilgisayarınızda **Python 3.10+** yüklü olmalı ve hedef Android cihaz bilgisayara **ADB (Android Debug Bridge)** üzerinden bağlı olmalıdır.

### 1. Ön Gereksinimler
* Bilgisayarınızda ADB sürücülerinin kurulu ve sistem yoluna (`PATH`) ekli olduğundan emin olun.
* Android cihazınızda **Geliştirici Seçenekleri** -> **USB Hata Ayıklama** modunu aktif edin.

### 2. Yükleme
Depoyu klonlayın ve gerekli bağımlılıkları yükleyin:

```bash
git clone [https://github.com/ebubekirbastama/ebs-baseband-defender-pro.git](https://github.com/ebubekirbastama/ebs-baseband-defender-pro.git)
cd ebs-baseband-defender-pro
pip install -r requirements.txt
```

### 3. Çalıştırma
Cihazınızı USB ile bağladıktan sonra şu komutla arayüzü başlatın:
```bash
python main.py
```

## 🔬 Teknik Detaylar & Log Analizi (Forensic Overview)

Yazılım, cihazın `radio` ve `main` günlük buffer'larını paralel iş parçacıklarında (Threading) asenkron olarak tarar. Aşağıdaki kritik modem sinyalleri regex mimarisiyle temizlenerek görselleştirilir:

| Log Komutu | Açıklama | Analiz Tipi |
| :--- | :--- | :--- |
| `^MONSC` | Serving Cell Information | Ana İstasyon Röntgeni |
| `^MONNC` | Neighbor Cell Information | Standart Çevre Taraması |
| `^LCACELLURC` | Huawei Specific Cell Update | Donanım Seviyesi Komşu Taraması |
| `+CLIP` / `GsmCallTracker` | Telephony Interface State | Arama ve Numara Takibi |
| `data-stall` | Telephony Data Stalling | Jammer & Sinyal Sıkışması |

---

## ⚖️ Yasal Uyarı (Disclaimer)

Bu araç eğitim, siber güvenlik araştırmaları ve adli bilişim analizi amacıyla geliştirilmiştir. Kullanıcıların kendi cihazları ve yetki dahilindeki ağlar üzerinde analiz yapması sorumluluğu tamamen kendilerine aittir. Olası kötüye kullanımlardan geliştirici sorumlu tutulamaz.

---
**Developed by EBS Security Research** 🚀
