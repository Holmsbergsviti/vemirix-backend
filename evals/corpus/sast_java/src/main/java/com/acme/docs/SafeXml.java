package com.acme.docs;

import javax.xml.parsers.DocumentBuilderFactory;

public final class SafeXml {

    public static DocumentBuilderFactory parser() throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f;
    }
}
