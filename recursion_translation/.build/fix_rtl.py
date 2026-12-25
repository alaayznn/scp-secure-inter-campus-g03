import zipfile, xml.etree.ElementTree as E, re
from pathlib import Path
root=Path(r'D:\SCP project\recursion_translation\.build')
ns={'a':'http://schemas.openxmlformats.org/drawingml/2006/main'}
with zipfile.ZipFile(root/'candidate.pptx') as src, zipfile.ZipFile(root/'candidate_rtl.pptx','w',zipfile.ZIP_DEFLATED) as dst:
    for item in src.infolist():
        data=src.read(item.filename)
        if re.fullmatch(r'ppt/slides/slide\d+\.xml',item.filename):
            r=E.fromstring(data)
            for p in r.findall('.//a:p',ns):
                if not any(re.search('[\u0600-\u06ff]', t.text or '') for t in p.findall('.//a:t',ns)):
                    continue
                pp=p.find('a:pPr',ns)
                if pp is None:
                    pp=E.Element('{'+ns['a']+'}pPr');p.insert(0,pp)
                pp.set('rtl','1');pp.set('algn','r')
                for pr in p.findall('.//a:rPr',ns)+p.findall('.//a:defRPr',ns):
                    pr.set('lang','ar-SA');pr.set('altLang','en-US')
            data=E.tostring(r,encoding='utf-8',xml_declaration=True)
        dst.writestr(item,data)
print(root/'candidate_rtl.pptx')
