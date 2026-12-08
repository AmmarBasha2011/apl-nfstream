"""مولّد تلقائياً — مكتبة nfstream لـ APL.

مكتبة nfstream للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية nfstream، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

NFSTREAM_FUNCS = {
    "نفستريم_انونيميزير_NF_انونيميزير": "nfstream.anonymizer.NFAnonymizer",
    "نفستريم_انونيميزير_NF_انونيميزير_بروسيس": "nfstream.anonymizer.NFAnonymizer.process",
    "نفستريم_بلوجين_NF_بلوجين": "nfstream.plugin.NFPlugin",
    "نفستريم_بلوجين_NF_بلوجين_عند_انتهاء": "nfstream.plugin.NFPlugin.on_expire",
    "نفستريم_بلوجين_NF_بلوجين_عند_حدّث": "nfstream.plugin.NFPlugin.on_update",
    "نفستريم_بلوجين_NF_بلوجين_عند_ينيت": "nfstream.plugin.NFPlugin.on_init",
    "نفستريم_بلوجين_NF_بلوجين_كلينوب": "nfstream.plugin.NFPlugin.cleanup",
    "نفستريم_بلوجينس_جا_4_JA4": "nfstream.plugins.ja4.JA4",
    "نفستريم_بلوجينس_جا_4_JA4_عند_انتهاء": "nfstream.plugins.ja4.JA4.on_expire",
    "نفستريم_بلوجينس_جا_4_JA4_عند_حدّث": "nfstream.plugins.ja4.JA4.on_update",
    "نفستريم_بلوجينس_جا_4_JA4_عند_ينيت": "nfstream.plugins.ja4.JA4.on_init",
    "نفستريم_بلوجينس_جا_4_احذف_جريس": "nfstream.plugins.ja4.remove_grease",
    "نفستريم_بلوجينس_جا_4_تشيك_كس_هيلو": "nfstream.plugins.ja4.check_cs_hello",
    "نفستريم_بلوجينس_جا_4_جلب_البن_قيمة": "nfstream.plugins.ja4.get_alpn_value",
    "نفستريم_بلوجينس_جا_4_جلب_بروتوكول": "nfstream.plugins.ja4.get_protocol",
    "نفستريم_بلوجينس_جا_4_جلب_تلس_فيرسيون": "nfstream.plugins.ja4.get_tls_version",
    "نفستريم_بلوجينس_جا_4_جلب_جا_4": "nfstream.plugins.ja4.get_ja4",
    "نفستريم_بلوجينس_جا_4_جلب_سني": "nfstream.plugins.ja4.get_sni",
    "نفستريم_بلوجينس_جا_4_جلب_نونجريس_نوم": "nfstream.plugins.ja4.get_nongrease_num",
    "نفستريم_بلوجينس_جا_4_ماك_البن_قائمة": "nfstream.plugins.ja4.make_alpn_list",
    "نفستريم_بلوجينس_جا_4_ماك_تلس_قاموس": "nfstream.plugins.ja4.make_tls_dict",
    "نفستريم_بلوجينس_جا_4_ماك_جا_4_ا": "nfstream.plugins.ja4.make_ja4_a",
    "نفستريم_بلوجينس_جا_4_ماك_جا_4_ب": "nfstream.plugins.ja4.make_ja4_b",
    "نفستريم_بلوجينس_جا_4_ماك_جا_4_ك": "nfstream.plugins.ja4.make_ja4_c",
    "نفستريم_بلوجينس_جا_4_ماك_سوبورتيد_قائمة": "nfstream.plugins.ja4.make_supported_list",
    "نفستريم_بلوجينس_جا_4_ماك_سيجناتوريلجس_قائمة": "nfstream.plugins.ja4.make_signaturealgs_list",
    "نفستريم_بلوجينس_جا_4_ماك_سيفير_قائمة": "nfstream.plugins.ja4.make_cipher_list",
    "نفستريم_بلوجينس_جا_4_ماك_هيديرس_قاموس": "nfstream.plugins.ja4.make_headers_dict",
    "نفستريم_بلوجينس_جا_4_ماك_يكستينسيونس_قاموس": "nfstream.plugins.ja4.make_extensions_dict",
    "نفستريم_بلوجينس_جا_4_ماك_ينتري": "nfstream.plugins.ja4.make_entry",
    "نفستريم_بلوجينس_جا_4_هل_جريس": "nfstream.plugins.ja4.is_grease",
    "نفستريم_بلوجينس_دهكب_DHCP": "nfstream.plugins.dhcp.DHCP",
    "نفستريم_بلوجينس_دهكب_DHCP_عند_حدّث": "nfstream.plugins.dhcp.DHCP.on_update",
    "نفستريم_بلوجينس_دهكب_DHCP_عند_ينيت": "nfstream.plugins.dhcp.DHCP.on_init",
    "نفستريم_بلوجينس_دهكب_مسج_نوع": "nfstream.plugins.dhcp.MsgType",
    "نفستريم_بلوجينس_سبلت_SPLT": "nfstream.plugins.splt.SPLT",
    "نفستريم_بلوجينس_سبلت_SPLT_عند_حدّث": "nfstream.plugins.splt.SPLT.on_update",
    "نفستريم_بلوجينس_سبلت_SPLT_عند_ينيت": "nfstream.plugins.splt.SPLT.on_init",
    "نفستريم_بلوجينس_سليسير_فلو_سليسير": "nfstream.plugins.slicer.FlowSlicer",
    "نفستريم_بلوجينس_سليسير_فلو_سليسير_عند_حدّث": "nfstream.plugins.slicer.FlowSlicer.on_update",
    "نفستريم_بلوجينس_سليسير_فلو_سليسير_عند_ينيت": "nfstream.plugins.slicer.FlowSlicer.on_init",
    "نفستريم_بلوجينس_مدنس_MDNS": "nfstream.plugins.mdns.MDNS",
    "نفستريم_بلوجينس_مدنس_MDNS_عند_حدّث": "nfstream.plugins.mdns.MDNS.on_update",
    "نفستريم_بلوجينس_مدنس_MDNS_عند_ينيت": "nfstream.plugins.mdns.MDNS.on_init",
    "نفستريم_ستريمير_NF_ستريمير": "nfstream.streamer.NFStreamer",
    "نفستريم_ستريمير_NF_ستريمير_إلى_بانداس": "nfstream.streamer.NFStreamer.to_pandas",
    "نفستريم_ستريمير_NF_ستريمير_إلى_كسف": "nfstream.streamer.NFStreamer.to_csv",
    "نفستريم_سيستيم_NF_سوكيت": "nfstream.system.NFSocket",
    "نفستريم_سيستيم_جلب_كون_مفتاح": "nfstream.system.get_conn_key",
    "نفستريم_سيستيم_جلب_كون_مفتاح_فروم_فلو": "nfstream.system.get_conn_key_from_flow",
    "نفستريم_سيستيم_سيستيم_سوكيت_ورفلو": "nfstream.system.system_socket_worflow",
    "نفستريم_سيستيم_سيمبليفي_بروتوكول": "nfstream.system.simplify_protocol",
    "نفستريم_سيستيم_طابق_فلو_كون": "nfstream.system.match_flow_conn",
    "نفستريم_سيستيم_كون_ذاكرة_مؤقتة": "nfstream.system.ConnCache",
    "نفستريم_سيستيم_كون_ذاكرة_مؤقتة_جلب_الأقل_حديثاً_مفتاح": "nfstream.system.ConnCache.get_lru_key",
    "نفستريم_سيستيم_كون_ذاكرة_مؤقتة_سكان": "nfstream.system.ConnCache.scan",
    "نفستريم_فلو_N_فلو": "nfstream.flow.NFlow",
    "نفستريم_فلو_N_فلو_انتهاء": "nfstream.flow.NFlow.expire",
    "نفستريم_فلو_N_فلو_تزامن": "nfstream.flow.NFlow.sync",
    "نفستريم_فلو_N_فلو_حدّث": "nfstream.flow.NFlow.update",
    "نفستريم_فلو_N_فلو_قيم": "nfstream.flow.NFlow.values",
    "نفستريم_فلو_N_فلو_مفاتيح": "nfstream.flow.NFlow.keys",
    "نفستريم_فلو_N_فلو_هل_يدل": "nfstream.flow.NFlow.is_idle",
    "نفستريم_فلو_UDPS": "nfstream.flow.UDPS",
    "نفستريم_فلو_بيثونيز_باكيت": "nfstream.flow.pythonize_packet",
    "نفستريم_ميتير_NF_ذاكرة_مؤقتة": "nfstream.meter.NFCache",
    "نفستريم_ميتير_NF_ذاكرة_مؤقتة_جلب_الأقل_حديثاً_مفتاح": "nfstream.meter.NFCache.get_lru_key",
    "نفستريم_ميتير_استهلك": "nfstream.meter.consume",
    "نفستريم_ميتير_جلب_فلو_مفتاح": "nfstream.meter.get_flow_key",
    "نفستريم_ميتير_جلب_فلو_مفتاح_فروم_بكت": "nfstream.meter.get_flow_key_from_pkt",
    "نفستريم_ميتير_سيند_خطأ": "nfstream.meter.send_error",
    "نفستريم_ميتير_كابتور_تراك": "nfstream.meter.capture_track",
    "نفستريم_ميتير_ميتير_سكان": "nfstream.meter.meter_scan",
    "نفستريم_ميتير_ميتير_كلينوب": "nfstream.meter.meter_cleanup",
    "نفستريم_ميتير_ميتير_وركفلو": "nfstream.meter.meter_workflow",
    "نفستريم_وتيلس_NF_نمط": "nfstream.utils.NFMode",
    "نفستريم_وتيلس_NF_يفينت": "nfstream.utils.NFEvent",
    "نفستريم_وتيلس_إنشاء_كسف_ملف_مسار": "nfstream.utils.create_csv_file_path",
    "نفستريم_وتيلس_افتح_ملف": "nfstream.utils.open_file",
    "نفستريم_وتيلس_افيلابل_كبوس_عدد": "nfstream.utils.available_cpus_count",
    "نفستريم_وتيلس_تشونكس_من_قائمة": "nfstream.utils.chunks_of_list",
    "نفستريم_وتيلس_حدّث_بيرفورمانسيس": "nfstream.utils.update_performances",
    "نفستريم_وتيلس_ريبيتيد_تيمير": "nfstream.utils.RepeatedTimer",
    "نفستريم_وتيلس_ريبيتيد_تيمير_إيقاف": "nfstream.utils.RepeatedTimer.stop",
    "نفستريم_وتيلس_ريبيتيد_تيمير_بدء": "nfstream.utils.RepeatedTimer.start",
    "نفستريم_وتيلس_ضبط_افينيتي": "nfstream.utils.set_affinity",
    "نفستريم_وتيلس_فاليدات_دوّر_فيليس": "nfstream.utils.validate_rotate_files",
    "نفستريم_وتيلس_فاليدات_فلوس_بير_ملف": "nfstream.utils.validate_flows_per_file",
    "نفستريم_وتيلس_كسف_كونفيرتير": "nfstream.utils.csv_converter",
    "نفستريم_وتيلس_ينتيرنال_حالة": "nfstream.utils.InternalState",
    "نفستريم_وتيلس_ينتيرنال_خطأ": "nfstream.utils.InternalError",
    "نفستريم_ينجين_ينجين_إنشاء_ينجين": "nfstream.engine.engine.create_engine",
    "نفستريم_ينجين_ينجين_سيتوب_ديسيكتور": "nfstream.engine.engine.setup_dissector",
    "نفستريم_ينجين_ينجين_سيتوب_صفّي": "nfstream.engine.engine.setup_filter",
    "نفستريم_ينجين_ينجين_سيتوب_كابتور": "nfstream.engine.engine.setup_capture",
    "نفستريم_ينجين_ينجين_فعّل_كابتور": "nfstream.engine.engine.activate_capture",
    "نفستريم_ينجين_ينجين_هل_ينتيرفاك": "nfstream.engine.engine.is_interface",
}

NFSTREAM_CONSTS = {
    "نفستريم_بلوجينس_جا_4_IP_PROTO_TCP": "nfstream.plugins.ja4.IP_PROTO_TCP",
    "نفستريم_بلوجينس_جا_4_IP_PROTO_UDP": "nfstream.plugins.ja4.IP_PROTO_UDP",
    "نفستريم_ميتير_FLOW_KEY": "nfstream.meter.FLOW_KEY",
    "نفستريم_ميتير_NDPI_LOAD_ERR": "nfstream.meter.NDPI_LOAD_ERR",
    "نفستريم_ميتير_NPCAP_LOAD_ERR": "nfstream.meter.NPCAP_LOAD_ERR",
    "نفستريم_ميتير_ينجين_LOAD_ERR": "nfstream.meter.ENGINE_LOAD_ERR",
    "نفستريم_وتيلس_NF_نمط_سينجل_FILE": "nfstream.utils.NFMode.SINGLE_FILE",
    "نفستريم_وتيلس_NF_نمط_مولتيبل_FILES": "nfstream.utils.NFMode.MULTIPLE_FILES",
    "نفستريم_وتيلس_NF_نمط_ينتيرفاك": "nfstream.utils.NFMode.INTERFACE",
}

IMPORT_MODULES = ['nfstream', 'nfstream.anonymizer', 'nfstream.engine.engine', 'nfstream.flow', 'nfstream.meter', 'nfstream.plugin', 'nfstream.plugins.dhcp', 'nfstream.plugins.ja4', 'nfstream.plugins.mdns', 'nfstream.plugins.slicer', 'nfstream.plugins.splt', 'nfstream.streamer', 'nfstream.system', 'nfstream.utils']
IMPORT_CHECK = r"(?<![\w.])(?:nfstream)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

NFSTREAM_HELP = [
    "# nfstream - مكتبة nfstream للغة APL",
]

_NFSTREAM_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _nfstream_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in NFSTREAM_CONSTS:
        return NFSTREAM_CONSTS[word]
    if word in NFSTREAM_FUNCS:
        return NFSTREAM_FUNCS[word] + (open_paren or "")
    return match.group(0)


def NFSTREAM_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _NFSTREAM_TOKEN.sub(_nfstream_replace, text)
