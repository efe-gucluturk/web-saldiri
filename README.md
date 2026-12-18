# web-saldiri

Apache/Nginx **erişim loglarında** yaygın web saldırı izlerini arar. Sadece okur; çevrimdışı, sadece
standart kütüphane.

```
python websaldiri.py samples/access.log
```

## İmzalar

SQL injection, XSS, dizin gezme (`../`, `/etc/passwd`), komut enjeksiyonu, Log4Shell (`${jndi:`),
hassas dosya arama (`.env`, `.git`, `wp-config`...), saldırı araçları (sqlmap, nikto, nmap...),
login sayfasına çok POST (kaba kuvvet) ve çok sayıda 404 (yol tarama). URL tek ve çift kodlama çözülür.
2xx yanıtlı bulgular "başarılı olmuş olabilir" diye işaretlenir (inceleme önceliği).

Çıkış kodu: `0` iz yok, `1` iz var, `2` hata.

## Sınırlar

İmza tabanlıdır: yeni/gizlenmiş saldırıları kaçırır, meşru istekleri yanlış işaretleyebilir.
Sadece "combined" log biçimi. POST gövdesi loglarda olmadığı için gövdedeki saldırılar görülmez.
Örnek veri uydurmadır.

## Test

```
python -m unittest discover -s tests
```
