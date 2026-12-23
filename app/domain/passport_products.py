"""Vendor-qualified MP VM namespaces and catalog aliases, never finding IDs.

A package is a feed (its version is not a software release). An EoS bulletin
has its own external key. Several Office applications share a lifecycle.
"""

from typing import NamedTuple


class Product(NamedTuple):
    label: str
    package: str
    eos: str = ""
    aliases: tuple[str, ...] = ()


PRODUCTS = (
    Product("7-Zip", "igor_pavlov.7-zip", "Igor-Pavlov-7-Zip", ("7zip", "Igor Pavlov 7-Zip")),
    Product("1C:Enterprise", "1csoft.1centerprise", "", ("1С:Предприятие", "1C:Предприятие")),
    Product("ViPNet Client", "infotecs.vipnet_client", "", ("InfoTeCS ViPNet Client",)),
    Product("OpenSSL", "openssl_project.openssl", "OpenSSL", ("OpenSSL Project OpenSSL",)),
    Product("Google Chrome", "google.google_chrome", "Google-Chrome", ("Chrome",)),
    Product("Microsoft Edge (Chromium)", "microsoft.edgechromium", "Microsoft-Edge-Chromium",
            ("Microsoft Edge Chromium", "Microsoft Edge")),
    Product("Microsoft .NET Framework", "microsoft.net_framework", "Microsoft-Net-Framework", (".NET Framework",)),
    Product("Microsoft .NET Runtime", "microsoft.netcore", "Microsoft-NET-Runtime", (".NET Runtime",)),
    Product("Microsoft Windows Desktop Runtime", "microsoft.netcore", "Microsoft-Windows-Desktop-Runtime"),
    Product("Microsoft .NET SDK", "microsoft.netcore", "Microsoft-NET-SDK", (".NET SDK",)),
    Product("Microsoft ASP.NET Core", "microsoft.netcore", "Microsoft-ASP-NET-Core", ("ASP.NET Core",)),
    Product("Microsoft SQL Server", "microsoft.sql_server", "Microsoft-SQL-Server", ("Microsoft Microsoft SQL Server",)),
    Product("Microsoft Windows Defender", "microsoft.defender"),
    Product("Microsoft Internet Explorer", "microsoft.microsoft_internet_explorer", "Microsoft-Internet-Explorer"),
    Product("Microsoft Visio Viewer", "microsoft.microsoft_visio", "Microsoft-OfficeViewers"),
    Product("Microsoft Office", "microsoft.office", "Microsoft-Office", ("Microsoft Office Click-to-Run",)),
    *(Product("Microsoft " + app, "microsoft.office", "Microsoft-Office")
      for app in ("Excel", "Word", "Outlook", "Access", "PowerPoint", "Publisher", "OneNote", "Visio", "Project")),
    Product("Windows", "microsoft.windows", "Microsoft-Windows", ("Microsoft Windows", "Windows Server")),
    Product("Silverlight", "microsoft.silverlight", "Microsoft-SilverLight", ("Microsoft Silverlight",)),
    Product("Microsoft XML Core Services", "microsoft.xml_core_services", "Microsoft-XML-Core-Services"),
    Product("Adobe Flash Player", "adobe.flash_player", "Adobe-Flash-Player"),
    Product("Adobe Flash Player for Microsoft Edge and Internet Explorer", "adobe.flash_player_ie",
            "Adobe-Flash-Player-for-Microsoft-Internet-Explorer",
            ("Adobe Flash Player for Microsoft Edge and Microsoft Internet Explorer",
             "Adobe Flash Player for Microsoft Internet Explorer")),
    Product("Adobe Pepper Flash Player", "google.adobe_pepper_flash_for_google_chrome",
            "Adobe-Pepper-Flash-for-Google-Chrome"),
    Product("Adobe Reader", "adobe", "Adobe-Reader"),
    Product("Adobe Acrobat Reader DC", "adobe", "Adobe-Acrobat-Reader-Classic", ("Adobe Acrobat Reader",)),
    Product("Adobe Acrobat DC", "adobe", "Adobe-Acrobat", ("Adobe Acrobat",)),
    Product("Adobe Shockwave Player", "adobe.shockwave_player", "Adobe-Shockwave-Player"),
    Product("AnyDesk", "anydesk.anydesk", "AnyDesk"),
    Product("Apache HTTP Server", "apache_software_foundation.apache_http_server", "Apache-HTTP-Server"),
    Product("CryptoPro CSP", "crypto-pro_company.cryptopro_csp", "CryptoPro-CSP"),
    Product("Docker Desktop", "docker.docker_desktop"),
    Product("Firefox", "mozilla", "Mozilla-Firefox", ("Mozilla Firefox", "Firefox ESR", "Mozilla Firefox ESR")),
    Product("Foxit Reader", "foxit.foxit_reader", "Foxit-Software-Foxit-Reader", ("Foxit Software Foxit Reader",)),
    Product("Git for Windows", "git-for-windows", "The-Git-Development-Community-Git-for-Windows-EOS"),
    Product("Go", "go", "Go", ("Golang",)),
    Product("Java", "oracle.javatm_platform", "JavaTM-Platform", ("Oracle Java", "Java SE", "Oracle JRE", "Oracle JDK")),
    Product("MongoDB", "mongodb.mongodb", "MongoDB"),
    Product("MySQL Server", "mysql.mysql_server", "MySQL", ("MySQL",)),
    Product("Notepad++", "notepad__.notepad__"),
    Product("Opera", "opera", "Opera-WebBrowser"),
    Product("PHP", "php.php", "PHP"),
    Product("PostgreSQL", "postgresql.postgresql", "PostgreSQL"),
    Product("Python", "python_software_foundation.python", "Python", ("Python Software Foundation Python",)),
    Product("Skype", "skype_technologies.skype", "Skype-Technologies-Skype"),
    Product("VLC Media Player", "videolan.vlc_media_player", "", ("VideoLAN VLC Media Player",)),
    Product("VMware Player", "vmware.player", "VMware-Player"),
    Product("VMware Workstation", "vmware.workstation", "VMware-Workstation"),
    Product("WinRAR", "rarlab.winrar"),
    Product("WinSCP", "martin_prikryl.winscp"),
    Product("Yandex Browser", "yandex.yandexbrowser"),
    Product("Zoom", "zoom_video_communications.zoom", "Zoom-Video-Communications-Zoom", ("Zoom Workplace",)),
)
