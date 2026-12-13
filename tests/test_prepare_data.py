from cti.prepare_data import classify_ioc


def test_classify_ioc_standard_and_defanged():
    assert classify_ioc("31.172.83[.]162:443") == [("ipv4", "31.172.83.162")]
    assert classify_ioc("91[.]142[.]74[.]28|30001") == [("ipv4", "91.142.74.28")]
    assert classify_ioc("hxxps://accessservicesonline[.]com/setup_wm.exe") == [
        ("url", "https://accessservicesonline.com/setup_wm.exe")
    ]
    assert classify_ioc("www.iwin[.]exposed/ir6g/") == [("url", "www.iwin.exposed/ir6g/")]
    assert classify_ioc("compdatasystems[.]com") == [("domain", "compdatasystems.com")]
    assert classify_ioc("rosettahome[.]top - BOINC C2") == [("domain", "rosettahome.top")]
    assert classify_ioc("45.142.166[.]112 (Sinkholed by Sekoia)") == [("ipv4", "45.142.166.112")]


def test_classify_ioc_hashes_multi_and_non_ioc():
    assert classify_ioc("R.exe (MD5: 60d5648d35bacf5c7aa713b2a0d267d3)") == [
        ("md5", "60d5648d35bacf5c7aa713b2a0d267d3")
    ]
    assert classify_ioc("proxyswitchyomega[.]pro hxxp://id[.]tnagofsg[.]com") == [
        ("domain", "proxyswitchyomega.pro"),
        ("url", "http://id.tnagofsg.com"),
    ]
    # Chrome extension ID (not hex) and truncated 63-char hash should be skipped
    assert classify_ioc("bibjgkidgpfbblifamdlkdlhgihmfohh") == []
    assert classify_ioc("ea9258e9975b8925a739066221d996aef19b4ef4fc91524f82e39d403f25579") == []
