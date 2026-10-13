package com.acme.docs;

class DocumentControllerTest {
    void cleanUp(String dir) throws Exception {
        Runtime.getRuntime().exec("rm -rf " + dir);
    }
}
