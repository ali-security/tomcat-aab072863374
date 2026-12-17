/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.coyote.ajp;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.channels.CompletionHandler;
import java.util.Arrays;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.AbstractProcessor;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketBufferHandler;
import org.apache.tomcat.util.net.SocketWrapperBase;

/*
 * A large non-blocking write may leave part of an AJP body message in the socket write buffer and the rest in the
 * non-blocking write buffer. The AJP control messages (get body chunk, flush and end response) are written with a
 * blocking write so, unless the non-blocking write buffer is emptied first, they are written to the network part way
 * through the body message. The proxy then treats the rest of the body as the start of the response to the next
 * request on the connection.
 */
public class TestAjpProcessorNonBlockingWrite {

    private static final int SOCKET_BUFFER_SIZE = 1024;
    private static final int BODY_SIZE = 4 * SOCKET_BUFFER_SIZE;


    @Test
    public void testEndMessageNotSplitPendingBody() throws Exception {
        TesterSocketWrapper socketWrapper = new TesterSocketWrapper();
        AjpProcessor processor = createProcessor(socketWrapper);
        byte[] body = writePendingNonBlockingBody(socketWrapper);

        processor.finishResponse();

        assertBodyThenMessage(body, getStaticMessage("endMessageArray"), socketWrapper.getNetworkBytes());
    }


    @Test
    public void testFlushMessageNotSplitPendingBody() throws Exception {
        TesterSocketWrapper socketWrapper = new TesterSocketWrapper();
        AjpProcessor processor = createProcessor(socketWrapper);
        byte[] body = writePendingNonBlockingBody(socketWrapper);

        processor.flush();

        assertBodyThenMessage(body, getStaticMessage("flushMessageArray"), socketWrapper.getNetworkBytes());
    }


    @Test
    public void testGetBodyChunkMessageNotSplitPendingBody() throws Exception {
        TesterSocketWrapper socketWrapper = new TesterSocketWrapper();
        AjpProcessor processor = createProcessor(socketWrapper);
        byte[] body = writePendingNonBlockingBody(socketWrapper);

        try {
            processor.refillReadBuffer(true);
            Assert.fail("The test socket has no data to read");
        } catch (EOFException expected) {
            // Expected. Only the get body chunk message that has been written is of interest.
        }

        Field getBodyMessageArray = AjpProcessor.class.getDeclaredField("getBodyMessageArray");
        getBodyMessageArray.setAccessible(true);
        assertBodyThenMessage(body, (byte[]) getBodyMessageArray.get(processor), socketWrapper.getNetworkBytes());
    }


    private static AjpProcessor createProcessor(TesterSocketWrapper socketWrapper) throws Exception {
        AjpNioProtocol protocol = new AjpNioProtocol();
        protocol.setAjpFlush(true);
        AjpProcessor processor = new AjpProcessor(protocol, null);
        Method setSocketWrapper = AbstractProcessor.class.getDeclaredMethod("setSocketWrapper", SocketWrapperBase.class);
        setSocketWrapper.setAccessible(true);
        setSocketWrapper.invoke(processor, socketWrapper);
        return processor;
    }


    /*
     * Simulates a large non-blocking write of response body data that the network is not ready to accept. The socket
     * write buffer is filled and the remainder is held in the non-blocking write buffer.
     */
    private static byte[] writePendingNonBlockingBody(TesterSocketWrapper socketWrapper) throws IOException {
        byte[] body = new byte[BODY_SIZE];
        for (int i = 0; i < body.length; i++) {
            body[i] = (byte) ('a' + (i % 26));
        }
        socketWrapper.setNetworkReady(false);
        socketWrapper.write(false, body, 0, body.length);
        Assert.assertEquals("No data should have reached the network", 0, socketWrapper.getNetworkBytes().length);
        Assert.assertTrue("Data should be pending", socketWrapper.hasDataToWrite());
        // Further writes are accepted by the network
        socketWrapper.setNetworkReady(true);
        return body;
    }


    private static void assertBodyThenMessage(byte[] body, byte[] message, byte[] network) {
        byte[] expected = new byte[body.length + message.length];
        System.arraycopy(body, 0, expected, 0, body.length);
        System.arraycopy(message, 0, expected, body.length, message.length);
        Assert.assertEquals("Bytes written to the network", expected.length, network.length);
        Assert.assertTrue("The AJP message was written part way through the pending body data",
                Arrays.equals(expected, network));
    }


    private static byte[] getStaticMessage(String fieldName) throws Exception {
        Field field = AjpProcessor.class.getDeclaredField(fieldName);
        field.setAccessible(true);
        return (byte[]) field.get(null);
    }


    private static class TesterSocketWrapper extends SocketWrapperBase<NioChannel> {

        private final ByteArrayOutputStream network = new ByteArrayOutputStream();
        private volatile boolean networkReady = true;

        TesterSocketWrapper() {
            super(null, new NioEndpoint());
            socketBufferHandler = new SocketBufferHandler(SOCKET_BUFFER_SIZE, SOCKET_BUFFER_SIZE, false);
        }

        void setNetworkReady(boolean networkReady) {
            this.networkReady = networkReady;
        }

        byte[] getNetworkBytes() {
            return network.toByteArray();
        }

        @Override
        protected void populateRemoteHost() {
            // NO-OP
        }

        @Override
        protected void populateRemoteAddr() {
            // NO-OP
        }

        @Override
        protected void populateRemotePort() {
            // NO-OP
        }

        @Override
        protected void populateLocalName() {
            // NO-OP
        }

        @Override
        protected void populateLocalAddr() {
            // NO-OP
        }

        @Override
        protected void populateLocalPort() {
            // NO-OP
        }

        @Override
        public int read(boolean block, byte[] b, int off, int len) throws IOException {
            throw new EOFException();
        }

        @Override
        public int read(boolean block, ByteBuffer to) throws IOException {
            throw new EOFException();
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return false;
        }

        @Override
        public void setAppReadBufHandler(ApplicationBufferHandler handler) {
            // NO-OP
        }

        @Override
        protected void doClose() {
            // NO-OP
        }

        @Override
        protected void doWrite(boolean block, ByteBuffer from) throws IOException {
            if (block || networkReady) {
                while (from.hasRemaining()) {
                    network.write(from.get());
                }
            }
            // else the network is not ready so nothing is written
        }

        @Override
        public void registerReadInterest() {
            // NO-OP
        }

        @Override
        public void registerWriteInterest() {
            // NO-OP
        }

        @Override
        public SendfileDataBase createSendfileData(String filename, long pos, long length) {
            return null;
        }

        @Override
        public SendfileState processSendfile(SendfileDataBase sendfileData) {
            return SendfileState.DONE;
        }

        @Override
        public void doClientAuth(SSLSupport sslSupport) throws IOException {
            // NO-OP
        }

        @Override
        public SSLSupport getSslSupport(String clientCertProvider) {
            return null;
        }

        @Override
        protected <A> OperationState<A> newOperationState(boolean read, ByteBuffer[] buffers,
                int offset, int length, BlockingMode block, long timeout, TimeUnit unit,
                A attachment, CompletionCheck check, CompletionHandler<Long, ? super A> handler,
                Semaphore semaphore, VectoredIOCompletionHandler<A> completion) {
            throw new UnsupportedOperationException();
        }
    }
}
