# Ghid: remote desktop propriu, bazat pe RustDesk

Acest repo este un fork al [RustDesk](https://github.com/rustdesk/rustdesk), pregătit
pentru a fi folosit cu **numele tău, logo-ul tău și serverul tău**. Clienții compilați de aici
se conectează doar la serverul tău și nu au nevoie de nicio configurare la instalare.

| Ce | Unde |
| --- | --- |
| Setările de branding (nume, server, cheie) | [`branding/brand.env`](branding/brand.env) |
| Logo-ul | [`branding/logo.png`](branding/logo.png) |
| Scriptul care aplică branding-ul | [`branding/apply.py`](branding/apply.py) |
| Serverul (Docker) | [`server/`](server/) |
| Versiune nouă pentru toate platformele | GitHub Actions → **Publish new version** |

Ordinea pașilor contează: **serverul primul**, pentru că el generează cheia pe care o
încorporezi în clienți.

---

## Pasul 1 — Pornește serverul

Ai nevoie de un calculator Linux pornit permanent: un VPS (1 vCPU / 1 GB RAM e suficient
pentru zeci de calculatoare), serverul tău cu Virtualmin sau un mini PC. Merge pe AlmaLinux,
Rocky, RHEL, Ubuntu și Debian. Ideal, un domeniu (ex. `remote.firma-mea.ro`)
care arată spre IP-ul lui — dacă schimbi vreodată IP-ul, schimbi doar DNS-ul, nu și clienții.

```bash
git clone https://github.com/danielneagu2000/Rust-Desktop.git
cd Rust-Desktop/server
sudo ./install.sh remote.firma-mea.ro
```

Scriptul instalează Docker (dacă lipsește), deschide porturile în firewall (`firewalld` sau
`ufw`), pornește `hbbs`, `hbbr` și panoul de securitate și la final afișează ceva de genul:

```
RENDEZVOUS_SERVER=remote.firma-mea.ro
RS_PUB_KEY=h5gYcaUJdmf0TSyIb296phdKvtJBhgY7a6SmrcQ280A=
```

Notează-le — îți trebuie la pasul 2.

**Porturi** (dacă ai și firewall la provider: AWS, Azure, Hetzner etc., deschide-le și acolo):
`21114-21117/tcp`, `21116/udp`, iar `21118-21119/tcp` doar dacă vrei clientul web.

**Backup obligatoriu:** `server/data/id_ed25519`. Este cheia privată a serverului. Dacă o
pierzi, trebuie să recompilezi și să reinstalezi toți clienții.

**Fără limite:** serverul open-source nu limitează numărul de calculatoare, durata sesiunilor
sau numărul de conexiuni simultane. Limitele implicite de viteză ale relay-ului sunt
dezactivate în `server/docker-compose.yml` (`TOTAL_BANDWIDTH`, `SINGLE_BANDWIDTH`,
`LIMIT_SPEED`), deci viteza depinde doar de rețeaua și procesorul serverului. Când cele două
calculatoare se pot conecta direct (P2P), traficul nici nu trece prin server. În aplicație,
la *Calitate imagine* poți alege „Cea mai bună” și FPS personalizat (până la 120).

Serverul acceptă doar clienți care au cheia lui publică (`-k _`). Cheia publică nu e secretă
(e în aplicație și în repo), deci asta oprește folosirea întâmplătoare, nu un atacator hotărât;
secretul real e cheia privată `id_ed25519`.

### Pe un mini PC (acasă sau la birou)

Funcționează la fel, cu AlmaLinux sau altă distribuție de mai sus:

1. Dă-i mini PC-ului un **IP fix în rețeaua locală** (rezervare DHCP din router).
2. Pe router, fă **port forwarding** către mini PC pentru `21114-21117/tcp` și `21116/udp`
   (plus `21118-21119/tcp` doar pentru clientul web). **Nu** redirecționa `21120` (panoul).
3. Dacă nu ai IP public fix, folosește un **DDNS** (No-IP, DuckDNS sau DDNS-ul din router) și
   pune numele DDNS în `RENDEZVOUS_SERVER`. Dacă IP-ul de la operator e în spatele CG-NAT
   (nu ai IP public deloc), cere unul public de la operator sau folosește un VPS.
4. Instalează cu panoul accesibil din rețeaua locală:

   ```bash
   sudo dnf -y install git        # pe AlmaLinux
   git clone https://github.com/danielneagu2000/Rust-Desktop.git
   cd Rust-Desktop/server
   sudo PANEL_BIND=0.0.0.0 ./install.sh remote.domeniul-tau.ro
   ```

   Scriptul deschide portul panoului (21120) doar pentru rețelele locale (192.168.x.x, 10.x.x.x,
   172.16-31.x.x). SELinux poate rămâne activ: volumele sunt etichetate corect.
5. Setează mini PC-ul să nu intre în sleep și, din BIOS, să pornească singur după o pană de
   curent (*Restore on AC power loss → Power On*).

## Pagina de descărcare

`install.sh` pornește și o pagină web de unde clienții tăi descarcă aplicația, la
`https://remote.rdndata.ro/` (sau `http://IP-FIX/` dacă folosești doar IP). Pagina:

- detectează sistemul vizitatorului și îi arată butonul potrivit (Windows, macOS, Linux, Android);
- listează toate variantele, cu dimensiune și sumă de control SHA-256;
- explică pașii (ID + parolă) și avertizează împotriva înșelătoriilor telefonice.

**Fișierele se actualizează singure:** la fiecare 15 minute (și la pornire) serverul verifică release-urile
din GitHub și descarcă ultima versiune compilată în `server/web/files/`. Manual:
`sudo systemctl start rdn-update`. Până la primul release, pagina afișează „În curând”.

**Ce trebuie să faci:**

1. În DNS-ul domeniului `rdndata.ro`, creează un record **A**: `remote` → IP-ul public al
   serverului / al routerului de acasă.
2. Pe router redirecționează și **80/tcp** și **443/tcp** către mini PC (pentru certificatul
   HTTPS gratuit Let's Encrypt, obținut automat de Caddy).
3. Completează datele de contact în `server/web/site.json` (`phone`, `email`, `hours`);
   secțiunea Contact apare doar dacă le completezi. Tot acolo, la `footer` → `menu`, stau
   linkurile din subsol (serviciile rdndata.ro, RDN Remote, RDN One, magazinul), aceleași pe
   paginile în română și în engleză.

Dacă pe server rulează deja Apache/Nginx (de exemplu Virtualmin), `install.sh` nu pornește
pagina ca să nu intre în conflict. În Virtualmin creează site-ul `remote.rdndata.ro` cu SSL
(Let's Encrypt din Virtualmin) și setează-i ca director rădăcină `.../Rust-Desktop/server/web`
(sau copiază acolo conținutul lui); `update_downloads.py` și folderul `files/` rămân la fel.

## Panoul de securitate

Rulează pe același server și primește automat jurnalele de la toate calculatoarele care
folosesc aplicația ta. Nu trebuie configurat nimic pe calculatoare: clienții trimit singuri
datele la `API_SERVER` din `branding/brand.env`, prin HTTPS (`https://remote.rdndata.ro`, ruta
`@api` din `server/Caddyfile`). Aplicațiile instalate înainte de 1.5.0-5 folosesc încă
`http://SERVER:21114`, de aceea portul 21114 rămâne deschis.

**Închiderea portului 21114**, când toate aplicațiile sunt actualizate: în panou, la Licențe,
coloana **Cheie** arată „legată” la toate calculatoarele. O aplicație veche rămasă pe 21114
nu-și mai ia licența și se blochează. Verificare în plus: comanda de mai jos afișează timp de
un minut conexiunile venite din afară pe 21114; dacă nu apare nimic, nu-l mai folosește nimeni.

```bash
for i in $(seq 60); do sudo ss -Htn state established '( sport = :21114 )' | grep -v 127.0.0.1; sleep 1; done
```

Cu firewalld (AlmaLinux/Rocky, de obicei cu Virtualmin):

```bash
sudo firewall-cmd --permanent --remove-port=21114-21119/tcp
sudo firewall-cmd --permanent --add-port=21115-21119/tcp
sudo firewall-cmd --reload
```

Cu ufw (Ubuntu/Debian):

```bash
sudo ufw delete allow 21114:21117/tcp
sudo ufw allow 21115:21117/tcp
```

Dacă serverul e în spatele unui router, scoate 21114 și din port forwarding. Panoul merge mai
departe: site-ul ajunge la el pe interiorul serverului. Nu închide 21115–21117/tcp, 21116/udp,
80 și 443. Dacă un client rămâne apoi fără licență, are o aplicație veche: îi instalezi
versiunea de pe site sau redeschizi portul cu aceleași comenzi, invers.

Ce arată:

- **Istoric conexiuni:** fiecare conexiune cu IP-ul sursă, calculatorul vizat, cine s-a
  conectat (ID și nume), tipul (control, transfer fișiere, terminal…), metoda de autentificare
  (parolă unică/permanentă, acceptare manuală, 2FA), durata și starea (activă, reușită, eșuată).
  Sfârșitul unei sesiuni îl anunță calculatorul controlat. Dacă nu mai apucă (aplicația e oprită
  forțat, calculatorul se stinge, pică rețeaua), panoul o închide singur în cel mult 20 de minute,
  cu ora la care calculatorul a raportat ultima dată conexiunea. Câte sesiuni are deschise un
  calculator chiar acum vezi în tab-ul **Dispozitive**, coloana **Sesiuni active**.
- **Brute-force pe IP:** pentru fiecare IP, din ultimele 30 de zile: încercări, reușite, eșuate,
  alarme și câte calculatoare a încercat; risc scăzut, mediu sau ridicat.
- **IP-uri blocate:** cele blocate automat de calculatoare (după 6 parole greșite într-un minut,
  după 30 în total) și lista ta de IP-uri blocate pe server, cu buton Blochează/Deblochează.
- **Alarme:** toate alarmele de securitate trimise de calculatoare.
- **Dispozitive:** ce calculatoare sunt online, nume, utilizator, sistem, IP public, și butonul
  **Deconectează** pentru a închide imediat o sesiune activă.

### Blocarea după încercări greșite

În tab-ul **IP-uri blocate**, cardul **Blocare după încercări greșite** stabilește, separat pentru
autentificarea în panou, în portalul clienților și pentru codurile de licență greșite introduse în
aplicație, după câte încercări se blochează o adresă IP și pentru câte minute (maxim 7 zile).
Implicit: panou și portal 10 încercări / 15 minute, coduri de licență 20 / 60 de minute.

Tot acolo, **Parole greșite la conectare (pe calculatoare)** stabilește blocarea făcută de aplicație
când cineva greșește parola de acces la un calculator: după câte parole greșite de pe aceeași
adresă și pentru câte minute. După expirare, o nouă parolă greșită blochează din nou. Cu 0 rămân
regulile aplicației: 6 greșeli într-un minut înseamnă 1 minut de blocare, iar 30 înseamnă blocare
până la repornirea aplicației. Calculatoarele primesc setarea în câteva secunde; necesită
versiunea 1.5.0-3 sau mai nouă a aplicației.
Schimbarea se aplică imediat. Dedesubt vezi adresele blocate acum și le poți debloca.

### Blocare automată și mod de protecție

Tot în tab-ul **IP-uri blocate**, cardul **Blocare automată și mod de protecție** (ambele pornite
implicit):

- **Blocare automată:** o adresă blocată de 3 ori în 30 de zile de regulile de mai sus e blocată
  1 zi, a doua oară 3 zile, apoi o săptămână și o lună. Dacă 3 adrese din aceeași rețea (/24 la IPv4, /64 la IPv6) sunt blocate, se
  blochează toată rețeaua. Blocarea oprește intrarea în panou și în portal, activarea licențelor și
  comenzile de shop de la acea adresă; calculatoarele care au deja licență merg normal. Blocările
  rămân și după repornirea serverului și apar în tabelul de mai sus, cu butonul **Deblochează**.
  Adresele de la care ai intrat în panou în ultimele 90 de zile și adresele shopului nu se
  blochează.
- **Mod de protecție:** la 30 de încercări greșite (parole, coduri de licență) din cel puțin 5 rețele
  în 15 minute, serverul consideră că e atacat. Cât durează atacul, rețelele care au greșit nu mai
  pot activa licențe („reîncearcă peste câteva minute”), iar comenzile din shop așteaptă; clienții
  din alte rețele își activează licențele normal. Modul se
  oprește singur la 15 minute după ultimul val, iar comenzile oprite de el se procesează atunci
  automat. În panou apare o bandă roșie cu butonul **Oprește acum**. Calculatoarele cu licență și
  intrarea ta în panou nu sunt afectate.

### Panoul pe internet, cu autentificare în doi pași

Pe un VPS poți deschide panoul la o adresă proprie, de exemplu `https://panou.rdndata.ro`:

1. În DNS adaugă un record **A**: `panou` → IP-ul serverului.
2. Pe server: `cd /root/Rust-Desktop && git pull && PANEL_DOMAIN=panou.rdndata.ro ./server/install.sh remote.rdndata.ro`
3. La final scriptul afișează un **cod QR** (sau cheia) pentru aplicația de autentificare de pe
   telefon (Google Authenticator, Microsoft Authenticator, Authy). Scanează-l o singură dată.
4. Intră la `https://panou.rdndata.ro`: întâi utilizatorul și parola, apoi, pe pagina următoare,
   codul de 6 cifre din aplicație. Pagina pentru cod e valabilă 5 minute; după aceea o iei de la
   capăt.

Codul din aplicație e **obligatoriu**. Dacă panoul nu are încă o cheie (de exemplu `PANEL_TOTP_SECRET`
e gol în `server/.env`), la prima intrare, după parolă, îți afișează o cheie nouă: în Google
Authenticator apeși **+** → **Introdu o cheie de configurare**, nume „RDN Remote”, tip „bazat pe
timp”, cheia afișată, apoi scrii în panou codul primit. Un cod folosit nu mai merge a doua oară.

Sesiunea ține 12 ore (butonul **Ieșire** o închide; durata se schimbă din tab-ul **Setări**).
După 10 încercări greșite de pe același IP (parolă sau cod), accesul de pe acel IP e blocat
15 minute (valorile se schimbă din tab-ul **IP-uri blocate**).

**Parola panoului** se păstrează doar criptată (hash), în baza de date a panoului. La prima
pornire se ia din `server/.env` (`PANEL_PASSWORD`); apoi o schimbi din **Setări** → **Contul
panoului** (cere parola actuală și codul din aplicație; celelalte sesiuni se închid). După
schimbare, parola din `server/.env` nu mai e valabilă. Dacă ai uitat parola, scrie una nouă în
`server/.env` la `PANEL_PASSWORD`, apoi, în folderul `server`, rulează `docker compose up -d panel`
(un simplu `restart` nu citește din nou `server/.env`): o parolă schimbată în `server/.env` devine
parola panoului.

**Telefon pierdut:** pe server, în folderul `server`, rulează `sudo touch data/resetare-acces`. La
următoarea intrare, după parolă, panoul îți cere să configurezi o cheie nouă (cea veche nu mai
merge), iar fișierul se șterge singur.

Acces: implicit panoul ascultă doar local pe server (port 21120). Utilizatorul și parola de
început sunt afișate de `install.sh` și salvate în `server/.env`.

- De pe calculatorul tău, prin tunel SSH: `ssh -L 21120:127.0.0.1:21120 root@SERVER`, apoi
  deschide `http://localhost:21120/`.
- Cu Virtualmin, prin HTTPS pe domeniul tău: în Virtualmin, la domeniul dorit,
  **Server Configuration → Edit Proxy Paths**, adaugă calea `/rustdesk-panel/` către
  `http://127.0.0.1:21120/`. Panoul e apoi la `https://domeniul-tau.ro/rustdesk-panel/`.
- Pe un mini PC în rețeaua locală: instalează cu `PANEL_BIND=0.0.0.0` (vezi mai sus).

Ce trebuie știut:

- „Blocat pe server” refuză conexiunile **prin relay** de la acel IP. Conexiunile directe P2P
  nu trec prin server; pe acelea le opresc protecțiile de pe calculatoare (blocare automată, 2FA,
  whitelist de IP).
- Calculatoarele raportează o tentativă eșuată per conexiune, nu fiecare parolă greșită;
  rafalele de parole greșite apar ca alarme.
- Jurnalele vin de la aplicații; cine are cheia publică ar putea trimite date false în panou,
  dar nu poate citi panoul și nu poate controla nimic. Datele se păstrează 180 de zile
  (`RETENTION_DAYS` în `server/.env`).

## Licențe

Cu `LICENSE_REQUIRED=Y` în `branding/brand.env`, aplicația **nu funcționează fără un cod de
licență valid**: nu se poate conecta la alte calculatoare și nu poate fi accesată. La prima
pornire afișează „Licență necesară” cu butonul **Activează licența**.

În panoul de securitate, tab-ul **Licențe**:

- **Licență nouă:** numele clientului, câte calculatoare acoperă, perioada (1, 3, 6, 9, 12 luni sau
  nelimitată). Primești un cod de forma `RDN-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX` (25 de caractere aleatorii), pe care îl trimiți clientului.
  Perioada începe la prima activare.
- **Prelungește** cu +1, +3, +6, +9 sau +12 luni (de la data expirării, sau de azi dacă a expirat).
- **Editează** (primul buton din dreapta fiecărei licențe): într-o singură fereastră schimbi
  clientul, nota, numărul de calculatoare, data de expirare (gol = nelimitată; la un cod
  neactivat, perioada în luni), conexiunile simultane, banda, „PC fără licență” și limita lui,
  „Parolă permanentă”.
  Tot acolo vezi calculatoarele licenței (cu **Eliberează locul**) și conexiunile ei active (cu
  **Deconectează**). Data nouă de expirare ajunge pe calculatoare în câteva secunde.
- **Revocă** sau **Reactivează** o licență; **Eliberează locul** unui calculator (tab-ul
  Dispozitive), de exemplu când clientul își schimbă calculatorul.
- Tab-ul **Dispozitive** arată pentru fiecare calculator licența și data expirării, plus cine e
  online fără licență validă.
- **Conexiuni** (coloana din tabel, butonul **Schimbă**, sau câmpul „Conexiuni simultane” la creare):
  câte sesiuni pot porni simultan dispozitivele licenței (implicit 1, 0 = nelimitat). O sesiune
  nouă peste limită se închide în ~3 secunde, cu mesajul „Licența … permite N conexiuni
  simultane…”, și apare în tab-ul **Alarme**. Un tehnician care deschide și transferul de fișiere
  spre același calculator nu consumă o conexiune în plus.
- **Bandă** (coloana din tabel, butonul **Schimbă**, sau câmpul „Bandă Mbit/s” la creare):
  limita de internet pentru calculatoarele licenței, în Mbit/s (gol sau 0 = nelimitat).
  Se aplică în câteva secunde, fără repornire.

Cum funcționează limita de bandă: fiecare calculator își limitează singur ce **trimite** într-o
sesiune (imaginea ecranului, sunetul, fișierele descărcate de pe el), indiferent dacă legătura
e directă sau prin serverul tău. Calitatea imaginii și fluiditatea se adaptează automat la limită,
ca pe o conexiune mai lentă. Ce contează e licența calculatorului **controlat**: dacă un client
cu limită 5 Mbit/s își controlează propriul calculator, sesiunea folosește cel mult ~5 Mbit/s.
Orientativ: 2–3 Mbit/s merg pentru lucru de birou, 5–10 Mbit/s pentru imagine fluidă la
rezoluție mare.

Clientul se poate conecta fără restricții între propriile dispozitive (calculator → calculator,
telefon → calculator), cât timp fiecare dispozitiv are licența activată (ocupă câte un loc).

Licența e necesară pe **toate** dispozitivele: și pe calculatoarele clienților, și pe ale
tehnicienilor. Pentru calculatoarele tale creează o licență „nelimitată” (de ex. „Intern RDN”).

- **PC fără licență** (coloana Conexiuni, butonul **Pornește** / **Oprește**; implicit oprit,
  și pentru licențele create din shop): calculatoarele licenței se pot conecta și la calculatoare
  fără licență, de exemplu la un client care tocmai a descărcat aplicația. Calculatorul fără
  licență poate fi doar controlat, nu se poate conecta nicăieri. Sesiunile se numără la
  conexiunile simultane ale licenței și apar în rapoartele și în portalul ei. Dacă oprești
  opțiunea sau licența expiră, sesiunile ei deschise pe calculatoare fără licență se închid în
  câteva secunde. Aplicația primește de la server un permis semnat, valabil 24 de ore, care
  conține doar ID-ul ei.
  Butonul **Limită** stabilește câte calculatoare fără licență **diferite** poate controla licența
  în 30 de zile (0 = nelimitat); tabelul arată câte a folosit, de ex. „3 / 10 în 30 zile”. Un
  calculator controlat deja în ultimele 30 de zile se reconectează oricând; unul nou peste limită
  e închis în câteva secunde, cu mesaj pentru tehnician, și apare în tab-ul **Alarme**.
  Butonul **Golește** pornește numărătoarea de la 0. Limită cunoscută: jurnalul de conexiuni pe
  care îl trimit aplicațiile nu e semnat (ca la RustDesk), deci cineva care știe ID-ul unui
  tehnician poate umple lista cu calculatoare false și îl poate bloca la calculatoare noi; în
  acest caz golești lista.
- **Parolă permanentă** (coloana Conexiuni, butonul **Pornește** / **Oprește**, sau bifa din
  **Editează**; implicit oprită, și pentru licențele create din shop): calculatoarele licenței pot
  folosi o parolă permanentă, pusă de client în aplicație (Setări → Securitate), cu care se
  conectează la ele oricând, de oriunde (acces nesupravegheat). Fără bifă, calculatoarele acceptă
  doar parola unică: în aplicație opțiunile cu parolă permanentă sunt inactive, iar clientul vede
  mesajul că o poate activa prin suport, ca pachet suplimentar, cu link spre pagina de suport.
  Opțiunea face parte din licența semnată, deci nu poate fi pornită din setările calculatorului;
  schimbarea ajunge pe calculatoare în câteva secunde dacă sunt online. Parola permanentă
  rămâne salvată pe calculator și funcționează din nou dacă pornești opțiunea. Un calculator
  setat să folosească **doar** parola permanentă nu mai acceptă nicio parolă cât timp opțiunea e
  oprită; clientul alege atunci „Folosește parola unică”. Cere aplicația 1.5.1 sau mai nouă: cele
  vechi nu verifică opțiunea și acceptă în continuare parola permanentă.

Cum funcționează: serverul semnează licența cu cheia lui (`server/data/id_ed25519`), iar aplicația
o verifică cu cheia publică pe care o are compilată, deci nu poate fi falsificată. Serverul o
reîmprospătează la fiecare ~15 secunde; o licență revocată sau expirată blochează aplicația în
câteva secunde dacă e online, iar sesiunile deschise sunt închise. Un calculator care nu poate
contacta serverul rămâne funcțional cel mult 7 zile.

Limită: codul sursă e public (AGPL-3.0), deci un programator poate compila o versiune fără
verificarea licenței și o poate conecta la serverul tău (cheia publică a serverului nu e
secretă). Licența oprește utilizarea obișnuită, nu un programator hotărât.

Ca o astfel de aplicație modificată să nu se poată conecta nici la calculatoarele cu licență,
bifează în **Setări** „Calculatoarele cu licență acceptă conexiuni doar din aplicații RDN Remote
cu licență validă”. Fiecare aplicație cu licență primește de la server un permis semnat (24 de
ore, doar cu ID-ul ei), pe care îl arată calculatorului la care se conectează; fără el, conexiunea
e refuzată. Bifează abia după ce toate aplicațiile tehnicienilor, inclusiv cele de pe telefon,
au versiunea nouă (coloana **Versiune** din Dispozitive): cele vechi nu trimit permisul.
Rămâne posibil ca cineva să modifice **ambele** aplicații (și pe cea controlată); doar serverul
de conexiuni (hbbs/hbbr, imaginea oficială RustDesk) ar putea opri și asta.

Pentru a opri temporar închiderea sesiunilor dispozitivelor fără licență (de ex. la teste cu
aplicația RustDesk oficială): `LICENSE_REQUIRED=N` în `server/.env`, apoi `docker compose up -d`.

### Ștergerea codurilor nefolosite

În tab-ul **Coduri de acces**, un cod **revocat** sau **expirat** are butonul **Șterge**.
Butonul **Șterge codurile nefolosite** din capul listei le șterge pe toate odată. Odată cu codul
dispar și calculatoarele activate cu el și conturile lui din portal; ștergerea nu se poate anula.
Un cod activ sau neactivat nu se poate șterge direct: îl revoci întâi, apoi îl ștergi.

## Legătura cu shopul (licențe automate)

La o comandă plătită în shop.rdndata.ro, panoul creează singur licența. Dacă același client
(același e-mail) are deja o licență pentru produsul respectiv, o prelungește, iar codul rămâne
același. Codul ajunge la client ca notă la comandă, pe care WooCommerce o trimite pe e-mail.
Implicit, nota pleacă **la 5 ore** după plată.

Configurare, o singură dată:

1. Panou → tab-ul **Shop** → **Salvează cheia**: lasă câmpul gol ca să se genereze o cheie sau
   scrie una de cel puțin 24 de caractere. Copiază cheia afișată.
2. WooCommerce → Setări → Avansat → **Webhook-uri** → Adaugă webhook:
   - nume: RDN Remote; stare: **Activ**; subiect: **Comandă actualizată**;
   - URL de livrare: adresa afișată în panou, `https://panou.rdndata.ro/shop/webhook`;
   - secret: cheia de la pasul 1.
3. WooCommerce → Setări → Avansat → **REST API** → Adaugă cheie, permisiune **Citire/Scriere**.
   Pune în panou cheia client (`ck_...`) și secretul client (`cs_...`). Fără ele, licențele se
   creează, dar codul îl trimiți tu (îl vezi în lista **Comenzi**).

Tot din tab-ul **Shop** schimbi tot ce ține de comenzi:

- **Reguli pentru comenzi**:
  - starea în care se creează licența (implicit În procesare și Finalizată);
  - dacă se prelungește licența existentă a clientului;
  - ce înmulțește cantitatea: conexiunile, calculatoarele, perioada sau nimic;
  - trimiterea automată a codului și întârzierea ei în minute (0 = imediat, 300 = 5 ore);
  - anularea sau dezactivarea automată a codurilor la rambursare sau anulare (pornită implicit);
  - adresa site-ului din mesaj.
- **Mesajul către client**: textul pentru licență nouă, pentru prelungire și semnătura, cu
  variabilele `{cod} {produs} {luni} {client} {comanda} {email} {site}`. Butonul
  **Textele implicite** le readuce pe cele inițiale.
- **Produse**: pentru fiecare ID de produs din WooCommerce, câte calculatoare, conexiuni și ce
  bandă primește. Perioada se ia din variația comandată (de ex. „12 Luni”); **Perioada
  implicită** e folosită doar dacă variația nu are perioadă.
- **Comenzi**: fiecare comandă cu codurile ei și starea trimiterii („se trimite peste 4 ore
  58 min”, „trimis”, „anulat”, „trimis · cod dezactivat”). Același lucru apare și sub client, în
  tab-ul **Coduri de acces**. Acțiunile disponibile:
  - **Trimite acum**: trimite mesajul imediat, fără să mai aștepte;
  - **Reprogramează**: alegi peste câte minute pleacă;
  - **Reîncearcă**: după o trimitere eșuată (altfel se reîncearcă singur la 30 de minute);
  - **Copiază mesajul**: ca să-l trimiți pe altă cale;
  - **Marchează trimis**: dacă l-ai trimis tu, nu mai pleacă automat;
  - **Anulează**, înainte de trimitere: codul nu mai pleacă și nu mai poate fi folosit;
  - **Dezactivează codul**, după trimitere: aplicațiile clientului se blochează la următoarea
    verificare.

Fluxul complet:

1. Clientul plătește un pachet în shop.
2. Panoul creează imediat codul, iar comanda apare cu „se trimite peste 5 ore”.
3. După 5 ore, codul pleacă printr-o notă adăugată pe comandă. WooCommerce o trimite clientului
   cu e-mailul „Notă client”, de pe adresa shopului.
4. Dacă comanda e anulată sau rambursată în WooCommerce, se întâmplă automat următoarele:
   - un cod netrimis se anulează și nu mai pleacă;
   - un cod deja trimis se dezactivează;
   - la o prelungire, lunile adăugate se retrag, iar licența rămâne activă.

   Comportamentul se poate opri din **Reguli pentru comenzi**.

Webhook-ul fără semnătura corectă e refuzat și primești un e-mail de alertă (de obicei înseamnă că
cheia secretă din WooCommerce nu e aceeași cu cea din panou).

### Versiunea PHP a shopului

Shopul (WordPress cu WooCommerce) rulează din decembrie 2026 pe **PHP 8.4**. Serverul RDN Remote
și panoul nu folosesc PHP, deci schimbarea nu îi atinge. Legătura cu shopul ține de două lucruri:
webhook-ul, prin care shopul anunță panoul la fiecare comandă, și REST API, prin care panoul pune
codul ca notă la comandă.

După ce schimbi versiunea PHP sau actualizezi WordPress ori WooCommerce, verifică:

1. Shopul se deschide, un produs se poate pune în coș, iar pagina de plată arată metoda de plată.
2. WooCommerce → **Stare**: rândul cu versiunea PHP arată versiunea nouă.
3. WooCommerce → Setări → Avansat → **Webhook-uri**: „RDN Remote” e tot **Activ**. WooCommerce
   îl dezactivează singur după mai multe livrări eșuate la rând.
4. Panou → tab-ul **Shop** → **Comenzi**: următoarea comandă plătită apare în listă, iar codul
   ajunge la „trimis”. La o trimitere eșuată apasă **Reîncearcă**.

### Comenzi în așteptarea aprobării

O comandă ajunsă într-o stare plătită care arată ciudat nu primește licența automat: apare în
tab-ul **Shop**, cardul **Comenzi în așteptarea aprobării**, cu motivul, produsele, totalul și
metoda de plată, și primești un e-mail. Motivele (fiecare se poate opri din **Reguli pentru
comenzi**):

- fără dată de plată;
- fără cod de tranzacție de la plată (de exemplu transfer bancar sau plată la livrare: verifici
  plata, apoi aprobi);
- total 0 la produsele RDN Remote;
- comanda nu a fost plasată din pagina de comandă a shopului (de exemplu creată de mână în
  WooCommerce);
- peste **limita zilnică**: mai multe licențe create sau prelungite din shop în 24 de ore decât
  limita aleasă (implicit 20);
- mod de protecție activ: aceste comenzi se procesează singure când se oprește.

**Aprobă** creează licența și trimite codul ca la orice comandă; **Respinge** nu creează nimic.
Fiecare comandă se aprobă o singură dată, chiar dacă butonul e apăsat de două ori. O comandă
anulată sau rambursată în shop înainte de aprobare se respinge singură. Dacă o comandă ajunge
între timp în regulă (de exemplu primește data plății), se procesează automat.

## Setări generale

Tab-ul **Setări**: cât durează sesiunea în panou și în portal, lungimea minimă a parolei din
portal și câte zile se păstrează istoricul (înlocuiește `RETENTION_DAYS` din `server/.env`).

- **Licențe doar pentru aplicațiile care semnează** (din 1.5.1-4): aplicațiile noi semnează fiecare
  cerere către server cu cheia calculatorului, iar serverul leagă licența de acea cheie (coloana
  **Cheie** din fereastra unei licențe: „legată” sau „nelegată”). Cine cunoaște doar codul unic al
  unui calculator nu-i mai poate folosi sau muta licența odată ce e legată. Cu setarea pornită,
  aplicațiile vechi nu mai primesc licența: pornește-o abia când contorul de lângă ea arată că toate
  calculatoarele cu licență au cheia.
- **Contul panoului:** schimbarea parolei panoului și starea Google Authenticator (vezi mai sus).
- **Alerte pe e-mail:** adresa (sau adresele, separate prin virgulă) care primește alertele și
  serverul de e-mail (SMTP: server, port, STARTTLS sau SSL, utilizator, expeditor, parolă; parola nu
  se mai afișează după salvare). **Trimite un e-mail de test** verifică setările. Panoul trimite
  e-mail la: intrare în panou de la o adresă nouă, adrese blocate după încercări greșite sau blocate
  automat, pornirea și oprirea modului de protecție, comenzi din shop în așteptarea aprobării sau cu
  semnătură greșită, schimbarea parolei sau a cheii Google Authenticator și backup automat eșuat.
  Cel mult un e-mail la 10 minute pentru același subiect (următorul spune câte s-au adunat).

## Raport pe client

Tab-ul **Rapoarte** din panou arată, pentru luna aleasă, fiecare licență: sesiuni pornite de pe
dispozitivele ei și orele de lucru, câte calculatoare au fost accesate, sesiuni primite, fișiere
transferate, de câte ori s-a atins limita de conexiuni și ultima activitate.

- **Export CSV (Excel)**: tot raportul lunii, gata de deschis în Excel (separator `;`).
- **CSV detaliat** (pe rândul unei licențe): fiecare sesiune, cu început, sfârșit, minute, cine s-a
  conectat, la ce calculator, tipul sesiunii și IP-ul.

Istoricul se păstrează 180 de zile (`RETENTION_DAYS` în `server/.env`), deci rapoartele acoperă
ultimele ~6 luni. Pentru evidență pe termen lung, descarcă lunar CSV-ul.

## Portalul organizației (pentru clienți)

Administratorii unei firme își gestionează singuri dispozitivele la
`https://remote.rdndata.ro/portal/` (merge și pe subdomeniul panoului, `/portal/`). Fiecare cont
vede doar licența lui.

1. În panou, tab-ul **Licențe**, apasă **Portal** pe rândul clientului și scrie e-mailul
   administratorului. Panoul afișează **o singură dată** parola generată; trimite-o clientului
   împreună cu adresa portalului. Dacă e-mailul are deja cont, primește o parolă nouă (așa resetezi
   parola unui client care a uitat-o). Numărul din buton arată câte conturi are licența.
2. Clientul se autentifică, își schimbă parola din **Contul meu** și poate adăuga colegi:
   **Administrator** (modifică) sau **Vizualizare** (doar vede).

Ce poate face administratorul clientului:

- **Dispozitive**: le vede pe toate (online, în sesiune, sistem, utilizator), le redenumește,
  închide o sesiune în curs și eliberează locul de licență al unui dispozitiv.
- **Drepturi pe dispozitiv**, aplicate la următoarea conexiune:
  - **Poate controla**: dacă e debifat, sesiunile pornite de pe acel dispozitiv se închid în câteva
    secunde, cu un mesaj explicit.
  - **Acceptă din afară**: dacă e debifat, calculatorul acceptă doar dispozitive din aceeași licență.
- **Istoric** (30 de zile) și **Rapoarte** lunare, cu CSV pentru Excel.

Limitele licenței (calculatoare, conexiuni simultane, bandă, prelungire) rămân la tine, în panou.
După 10 parole greșite de pe aceeași adresă, autentificarea în portal se blochează 15 minute
(valorile se schimbă din panou, vezi mai jos).
Dacă revoci licența, conturile ei din portal nu mai pot intra.

## Backup și restaurare

Un backup conține tot ce nu poate fi refăcut: **cheia serverului** (`id_ed25519`, de care depind
toate aplicațiile instalate), ID-urile înregistrate, **licențele**, istoricul conexiunilor,
IP-urile blocate și setările (`server/.env`).

- **Automat:** panoul face un backup pe zi în `server/data/backups/` și păstrează ultimele 14.
- **Manual:** panoul → tab-ul **Backup** → **Creează backup acum**, apoi **Descarcă (criptat)**.
- **Important:** descarcă periodic (de ex. săptămânal) un backup pe alt dispozitiv (laptop,
  stick, cloud). Backup-urile de pe mini PC se pierd odată cu discul lui.
- Un backup **descărcat** e criptat (fișier `.tar.gz.enc`) cu parola pe care o alegi la descărcare
  (minim 12 caractere). Fără parolă nu se poate citi și nici restaura: păstreaz-o separat de fișier
  (de exemplu într-un manager de parole). Backup-urile de pe server rămân necriptate, pentru
  restaurarea rapidă.

**Restaurare din panou** (același server): tab-ul **Backup** → alegi fișierul, scrii parola
backup-ului (pentru unul descărcat, criptat) → **Restaurează**.
Se restaurează licențele, istoricul, dispozitivele și IP-urile blocate; înainte se face automat
un backup al stării curente. Un backup de pe alt server (altă cheie) e refuzat aici.

Restaurarea **nu schimbă site-ul**: fișierele lui nu sunt în backup. Rămân ca înainte și domeniul
site-ului și al panoului, parola și cheia Google Authenticator ale panoului, precum și setările din
panou; din backup vin doar datele (licențe, istoric, dispozitive, IP-uri blocate) și restul
setărilor din `server/.env`.

**Restaurare completă** (mini PC nou, disc defect, cheie pierdută):

```bash
git clone https://github.com/danielneagu2000/Rust-Desktop.git
cd Rust-Desktop/server
sudo PANEL_BIND=0.0.0.0 ./install.sh remote.rdndata.ro     # instalează Docker și pornește
sudo ./restore.sh /cale/rdn-backup-....tar.gz.enc        # cere parola backup-ului, pune la loc cheia, licențele, setările
```

După restaurare, cheia publică afișată trebuie să fie aceeași cu `RS_PUB_KEY` din
`branding/brand.env`: așa aplicațiile deja instalate se reconectează singure, fără reinstalare.

## Pasul 2 — Configurează branding-ul

Direct pe GitHub (nu ai nevoie de nimic instalat):

1. Deschide `branding/brand.env` → iconița creion (Edit) și completează:
   - `APP_NAME` — numele aplicației, ex. `FirmaDesk` (doar litere și cifre, fără spații);
   - `RENDEZVOUS_SERVER` și `RS_PUB_KEY` — valorile de la pasul 1.
2. Opțional: înlocuiește `branding/logo.png` cu logo-ul tău (Add file → Upload files, același
   nume). PNG pătrat, ideal 1024×1024, **cu fundal transparent**.
3. Commit pe `master`.

Workflow-ul **Apply branding** pornește automat, rescrie sursele (nume, server, cheie,
toate iconițele pentru Windows/macOS/Linux/Android/iOS) și face singur un commit
„Apply branding from branding/brand.env”. Durează ~1 minut; urmărește-l în tab-ul
**Actions**.

Local, același lucru:

```bash
pip install pillow
python3 branding/apply.py          # aplică
python3 branding/apply.py --check  # verifică
```

## Pasul 3 — Publică o versiune

Regula: nicio versiune nu se publică fără o verificare de securitate a codului care pleacă.

1. Verifică tot ce s-a schimbat de la ultima versiune (`AGENTS.md`, la „Releases”).
2. Copiază numărul ultimei salvări de pe `master` (pe GitHub, pagina proiectului, lângă mesajul
   ultimei salvări: 7 litere și cifre, de exemplu `36fa58d`).
3. În GitHub: **Actions → Publish new version → Run workflow**, cu numărul acela în câmpul cerut.

Dacă între timp a apărut o salvare nouă pe `master`, publicarea se oprește singură și verificarea se
reia pentru codul nou. Workflow-ul:

1. verifică întâi că branding-ul e aplicat (refuză să compileze un client nebranduit);
2. alege singur eticheta următoare a versiunii din cod: `1.5.2-1`, apoi `1.5.2-2` … `1.5.2-9`
   (când se schimbă numărul: la „Actualizare la o versiune nouă RustDesk”);
3. compilează pentru toate platformele (**1–2 ore**; minutele GitHub Actions sunt gratuite
   pentru repo-uri publice);
4. **numai dacă toate compilările au reușit**, publică release-ul ca „final” (adaugă
   `update-manifest.json`);
5. păstrează pe GitHub cel mult **5 versiuni**: după publicare șterge, cu tot cu etichetă,
   versiunile mai vechi al căror build a eșuat și pe cele mai vechi decât ultimele 5.

Un release nefinalizat (în lucru sau eșuat) nu ajunge niciodată la clienți sau pe server.

**Dacă o compilare pică din cauza GitHub, nu a codului**, versiunea nu se pierde: când rularea s-a
terminat, deschide-o din **Actions** și apasă **Re-run jobs → Re-run failed jobs**. Se refac doar
variantele căzute, cu același număr de versiune. Cazurile văzute până acum:

- `armv7 … exec format error`: varianta pentru Linux ARM pe 32 de biți a primit o mașină care nu
  mai rulează programe pe 32 de biți; la repornire primește alta;
- `The job was not acquired by Runner`: GitHub nu avea liberă nicio mașină macOS.

Orice altă eroare se caută în cod, nu se repornește la întâmplare.

Ce primești în release:

| Platformă | Fișiere |
| --- | --- |
| Windows (x64, ARM64, plus versiune x86 pentru Windows 7) | `.exe`, `.msi` |
| macOS (Intel și Apple Silicon) | `.dmg` |
| Linux | `.deb`, `.rpm`, `.AppImage`, Flatpak (x86_64 și ARM) |
| Android | `.apk` pe arhitecturi — **trebuie semnat**, vezi mai jos |
| iOS | nu se publică (necesită cont Apple Developer) — vezi mai jos |

## Pasul 4 — Instalează pe calculatoare

- **Calculatorul controlat:** instalează aplicația, apoi în Setări → Securitate setează o
  **parolă permanentă** pentru acces nesupravegheat. Pe Windows, instalarea completă
  (nu modul portabil) rulează ca serviciu și pornește odată cu sistemul.
- **Calculatorul tău (operator):** instalează aceeași aplicație și conectează-te cu ID-ul
  calculatorului controlat.
- Pe macOS trebuie acordate manual permisiunile *Screen Recording* și *Accessibility*.
- Pe Linux, controlul funcționează cel mai bine pe X11. Pe Wayland, din 1.5.2-1, aplicația instalată
  din `.deb`, `.rpm` sau pachetul Arch are în Setări opțiunea **Folosește captura de ecran DRM**: vede
  ecranul fără să mai ceară voie de fiecare dată, inclusiv la ecranul de conectare. E oprită din start;
  pornește-o doar pe calculatoarele la care e nevoie de acces fără cineva în față.

## Semnarea aplicațiilor (recomandat pentru producție)

Fără semnare, aplicațiile funcționează, dar apar avertismente:

- **Windows:** SmartScreen spune „editor necunoscut”. Rezolvare: certificat de code signing.
- **macOS:** Gatekeeper blochează aplicația la prima pornire (click dreapta → Open).
  Rezolvare: cont Apple Developer (99 $/an). Pune certificatul în secretele repo-ului
  (Settings → Secrets → Actions): `MACOS_P12_BASE64`, `MACOS_P12_PASSWORD`,
  `MACOS_CODESIGN_IDENTITY`, `MACOS_NOTARIZE_JSON`.
- **Android (obligatoriu):** un APK nesemnat nu se poate instala. Generează o singură dată
  o cheie și păstreaz-o (cu aceeași cheie se pot instala update-urile peste versiunea veche):

  ```bash
  keytool -genkeypair -v -keystore firma.jks -alias firma -keyalg RSA -keysize 4096 -validity 10000
  base64 -w0 firma.jks > firma.jks.b64
  ```

  Apoi, în Settings → Secrets and variables → Actions, adaugă: `ANDROID_SIGNING_KEY`
  (conținutul din `firma.jks.b64`), `ANDROID_ALIAS` (`firma`), `ANDROID_KEY_STORE_PASSWORD`
  și `ANDROID_KEY_PASSWORD` (parola aleasă). Fă backup la `firma.jks`.
- **iOS:** Apple nu permite instalarea fără semnare (cont Apple Developer + TestFlight sau
  distribuție enterprise). De reținut: **un iPhone/iPad poate doar controla alte
  dispozitive, nu poate fi controlat** — este o limitare a iOS, valabilă și pentru AnyDesk.

## Actualizări automate

După ce un release e final, totul merge singur, fără intervenția ta:

| Ce | Cum | Când |
| --- | --- | --- |
| Pagina de descărcare | serverul aduce noile kituri de pe GitHub | la cel mult 15 minute după release |
| Serverul (panou, site, configurație) | serverul trece la codul release-ului (`auto_update.sh`) | la fel |
| Aplicația pe **Windows**, instalată | se descarcă și se instalează singură, când nu e nicio sesiune activă | la verificarea periodică a aplicației |
| Aplicația pe **Windows**, pornită fără instalare (portabilă) | mesajul „versiune nouă” are butonul **Instalează**: după instalare, aplicația trece singură pe ultima versiune; linkul **Descarcă** de sub buton duce la site | la fel |
| Aplicația pe **macOS** | se actualizează prin serviciul de fundal (dacă aplicația e instalată) | la fel |
| Aplicația pe **Linux** și **Android** | apare mesajul „versiune nouă”, cu link spre pagina de descărcare | la fel |

Forțezi verificarea pe server cu `sudo systemctl start rdn-update` (jurnal:
`journalctl -u rdn-update`).

**Windows fără instalare, versiuni până la 1.5.1-5:** acolo mesajul „versiune nouă” are doar
butonul **Descarcă**, care deschide site-ul, iar butonul **Instalează** nu apare. Fișierul nou
descărcat nu ajută cât timp aplicația veche rulează: închiderea ferestrei doar o ascunde, iar
la deschiderea fișierului nou Windows aduce înapoi fereastra veche. Ce îi spui clientului, o
singură dată:

1. Oprește aplicația veche: Ctrl+Shift+Esc → **RDN Remote** → **Termină activitatea** (sau
   repornește calculatorul).
2. Deschide fișierul descărcat de pe site: e ultima versiune, deci apare butonul **Instalează**.
3. Apasă **Instalează**. De acum aplicația se actualizează singură.

Actualizarea oprește serviciile cât mai puțin: paginile site-ului se schimbă din mers, panoul
repornește în aproximativ o secundă, iar serverul web (Caddy) repornește, câteva secunde, doar
când s-a schimbat `server/Caddyfile`. Dacă modifici manual `Caddyfile` pe server (după un
`git pull`), rulează `docker compose restart web`: o simplă reîncărcare nu vede fișierul nou. După
actualizare, scriptul verifică timp de un minut că rulează serverul RustDesk (hbbs, hbbr), că
răspund panoul și site-ul. Dacă ceva nu merge, **revine singur la versiunea de dinainte** și
scrie motivul în jurnal.

Siguranță: aplicația întreabă serverul tău care e ultima versiune, dar **descarcă doar din
release-urile acestui repo de pe GitHub** (lista permisă e compilată în aplicație), deci
nici un server compromis nu o poate face să instaleze altceva.

Reguli:

- Nu modifica fișiere din repo direct pe server (de ex. `server/web/site.json`): modifică-le
  în GitHub. Dacă găsește modificări locale, actualizarea serverului se oprește ca să nu le piardă.
- Serverul doar **avansează**: trece la un release final numai dacă acesta e mai nou decât codul
  pe care îl are. Dacă ai adus pe server cod mai nou din `master` (`git checkout master && git pull`),
  rămâne pe el până apare un release care îl include; site-ul și panoul nu revin la o versiune
  mai veche. Backup-ul și restaurarea nu ating site-ul. Singurul lucru de pe site pe care
  actualizarea îl schimbă singură e lista de kituri din secțiunea de descărcări, când apare o
  versiune nouă a aplicației.
- Actualizarea automată e obligatorie (`AUTO_UPDATE=FORCE` în `branding/brand.env`):
  utilizatorul nu o poate opri din setări, iar mesajul „versiune nouă” nu se poate închide (pe
  Mac se poate ascunde până la următoarea pornire a aplicației). Cu `AUTO_UPDATE=Y` e pornită
  implicit și utilizatorul o poate opri; cu `N` e oprită.
- Pe același număr de versiune încap 9 revizii (`1.5.2-1` … `1.5.2-9`); după -9 urmează
  numărul următor, `1.5.3-1`. Numărul e al tău și nu depinde de versiunea RustDesk (vezi mai jos).

## Ce schimbă branding-ul și ce nu

Se schimbă: numele afișat, serverul și cheia încorporate, iconițele și logo-ul, firma
care publică (metadate), textul de licență al instalatorului MSI, adresa de unde se verifică
actualizările.

Tot din `branding/brand.env` vin câteva setări implicite ale aplicației: actualizarea automată
(`AUTO_UPDATE`), închiderea sesiunilor inactive (`IDLE_DISCONNECT_MINUTES`) și felul în care apare
ecranul de la distanță pe calculator (`VIEW_STYLE`): `adaptive` îl potrivește la fereastră,
`original` îl arată 1:1, deci mai mare decât fereastra dacă rezoluția de acolo e mai mare. Se aplică
la calculatoarele la care te conectezi prima dată; la unul folosit deja rămâne alegerea făcută în
meniul sesiunii (Afișare → „Scalare automată” / „Dimensiune originală”).

Există două nume: `APP_NAME` (tehnic, fără spații, ex. `RDNRemote`), folosit în aplicație,
în foldere și în numele serviciilor, și `DISPLAY_NAME` (ex. `RDN Remote`), afișat de sistem
pe scurtături, pe ecranul telefonului și în proprietățile fișierului.

Pe sisteme:

- **Windows:** instalatorul redenumește executabilul în `RDNRemote.exe`.
- **macOS:** aplicația se numește `RDNRemote.app`.
- **Android:** identificator propriu (`ANDROID_APP_ID`, implicit `ro.rdndata.remote`), deci
  se instalează lângă un RustDesk existent. Nu-l schimba după prima distribuire.
- **Linux:** pachetul, executabilul și serviciul rămân `rustdesk` (procesul de build
  oficial); codul le caută sub acest nume. Pe un calculator cu RustDesk oficial instalat,
  pachetul RDN Remote îl înlocuiește.

## Actualizare la o versiune nouă RustDesk

Îmbunătățirile din RustDesk se preiau automat, dar intră în aplicație doar cu acordul tău:

1. În fiecare luni dimineața, workflow-ul **Sync RustDesk releases** verifică dacă RustDesk
   a publicat o versiune nouă. Se ia doar versiunea marcată de RustDesk ca stabilă
   („Latest” pe GitHub, ex. `1.5.1`), niciodată `nightly` sau „Pre-release”.
2. Dacă da, o importă și deschide un **pull request „Actualizare RustDesk X.Y.Z”** către
   `master`. Descrierea spune ce s-a schimbat, dacă se îmbină fără conflicte cu
   modificările RDN (branding, licențe, server) și dacă branding-ul se aplică în continuare.
3. Tu (sau eu, la cerere) apeși **Merge**. Branding-ul se reaplică singur după merge.
4. Rulezi **Publish new version**, cu numărul salvării verificate (vezi „Pasul 3”); clienții și serverul se actualizează ca de obicei.

Verificarea se poate porni și manual: Actions → **Sync RustDesk releases** → Run workflow
(opțional cu o versiune anume).

De știut:

- **Numărul versiunii rămâne al tău**, nu sare după cel al RustDesk. O versiune cu funcții noi
  primește numărul următor (1.5.1-7 → 1.5.2-1), iar una cu reparații mici crește doar cifra de la
  coadă (1.5.2-1 → 1.5.2-2); după -9 se trece la numărul următor. Versiunea 1.5.2-1 are în ea
  noutățile din RustDesk 1.5.5.
- Dacă GitHub nu permite workflow-urilor să deschidă pull request-uri (setarea
  Settings → Actions → General → „Allow GitHub Actions to create and approve pull
  requests”), workflow-ul deschide în loc un **issue** cu link-ul spre pull request.
- Designul și datele RDN rămân ale tale: numele, logo-ul, iconițele și link-urile se
  reaplică după fiecare merge; panoul, site-ul, licențele și scripturile serverului sunt
  verificate la fiecare preluare să rămână neschimbate; datele (licențe, istoric, backup-uri,
  parole, cheia serverului) stau doar pe server, nu în repo, deci nu sunt atinse niciodată.
- Dacă descrierea anunță **conflicte**, **ATENȚIE: fișiere RDN** sau că **branding-ul nu
  se mai aplică**, nu face merge; cere-mi să le rezolv.
- Fișierele de compilare din `.github/` nu se preiau (sunt adaptate pentru RDN Remote);
  descrierea le listează pe cele pe care RustDesk le-a schimbat, ca să le portăm manual.
- Ramura `upstream-rustdesk` conține sursele RustDesk neschimbate, câte un commit pe
  versiune; nu lucra pe ea.
- **O singură dată, înainte de prima preluare:** workflow-ul are nevoie de un token cu
  dreptul de a scrie fișiere de workflow (cel implicit al GitHub nu-l are, iar ramurile noi
  conțin fișierele `.github/` ale RustDesk). Pe GitHub: Settings (contul tău) → Developer
  settings → Personal access tokens → **Fine-grained tokens** → Generate new token, doar
  pentru repo-ul `Rust-Desktop`, cu permisiunile **Contents** și **Workflows** pe „Read and
  write”. Apoi în repo: Settings → Secrets and variables → Actions → New repository secret,
  numele `RUSTDESK_SYNC_TOKEN`, valoarea = token-ul. Fără el, rularea se oprește cu
  „GitHub refused the push”. Când token-ul expiră, generezi altul și actualizezi secretul.

## Licență

RustDesk este licențiat **AGPL-3.0** (vezi `LICENCE`). Pe scurt: poți folosi și modifica
liber, inclusiv comercial, dar dacă distribui aplicația modificată (inclusiv clienților
tăi), codul sursă modificat trebuie să fie disponibil sub aceeași licență. Acest repo fiind
public, condiția este îndeplinită. Nu folosi numele și logo-ul „RustDesk” pentru produsul
tău — de aceea există `APP_NAME`.
