/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.TLSClientHelloExtractor.ExtractorResult;

public class TestTLSClientHelloExtractor {

    @Test
    public void testInputNeedRead01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);
        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed02() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 4
        testInput.put((byte) 0);
        testInput.put((byte) 4);
        // Type 1 (client hello)
        testInput.put((byte) 1);
        // Client hello size 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    public void doTestInputMalformed(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        extractor.getResult();
    }


    public void doTestInputNeedRead(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        ExtractorResult result = extractor.getResult();
        Assert.assertEquals(ExtractorResult.NEED_READ, result);
    }


    @Test
    public void testSniHostName() throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(createClientHello("localhost"));
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("localhost", extractor.getSNIValue());
    }


    /*
     * RFC 6066 does not permit a trailing period. Accepting one would allow the
     * SNI host name [foobar.] to select a different SSLHostConfig to the one
     * selected for the host name [foobar] used for the virtual host mapping.
     */
    @Test(expected=IOException.class)
    public void testSniHostNameTrailingPeriod() throws IOException {
        new TLSClientHelloExtractor(createClientHello("localhost."));
    }


    private static ByteBuffer createClientHello(String sniHostName) {
        byte[] hostName = sniHostName.getBytes(StandardCharsets.UTF_8);

        // Server name extension
        ByteBuffer extensions = ByteBuffer.allocate(9 + hostName.length);
        // Extension type 0 (server name)
        extensions.putChar((char) 0);
        // Extension size
        extensions.putChar((char) (5 + hostName.length));
        // Server name list size
        extensions.putChar((char) (3 + hostName.length));
        // Name type 0 (host name)
        extensions.put((byte) 0);
        // Host name
        extensions.putChar((char) hostName.length);
        extensions.put(hostName);
        extensions.flip();

        // Client hello body
        ByteBuffer clientHello = ByteBuffer.allocate(1024);
        // TLS 1.2
        clientHello.put((byte) 3);
        clientHello.put((byte) 3);
        // Random
        clientHello.put(new byte[32]);
        // Session ID length 0
        clientHello.put((byte) 0);
        // One cipher suite (TLS_RSA_WITH_AES_128_CBC_SHA)
        clientHello.putChar((char) 2);
        clientHello.putChar((char) 0x002F);
        // One compression method (null)
        clientHello.put((byte) 1);
        clientHello.put((byte) 0);
        // Extensions
        clientHello.putChar((char) extensions.remaining());
        clientHello.put(extensions);
        clientHello.flip();

        ByteBuffer result = ByteBuffer.allocate(2048);
        // TLS handshake
        result.put((byte) 22);
        // TLS 1.0
        result.put((byte) 3);
        result.put((byte) 1);
        // Record length
        result.putChar((char) (4 + clientHello.remaining()));
        // Type 1 (client hello)
        result.put((byte) 1);
        // Client hello size
        result.put((byte) 0);
        result.putChar((char) clientHello.remaining());
        result.put(clientHello);
        // Left in write mode as the extractor expects
        return result;
    }
}
