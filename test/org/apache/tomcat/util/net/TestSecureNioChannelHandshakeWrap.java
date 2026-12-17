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
package org.apache.tomcat.util.net;

import java.io.Closeable;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousServerSocketChannel;
import java.nio.channels.AsynchronousSocketChannel;
import java.nio.channels.CompletionHandler;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLSession;

import org.junit.After;
import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.res.StringManager;

/**
 * Regression tests for CVE-2024-38286. A malicious TLS peer can drive the
 * server's {@link SSLEngine} into a state where {@code unwrap()} repeatedly
 * reports {@link HandshakeStatus#NEED_WRAP} (e.g. a flood of TLS 1.3 key update
 * requests) causing unbounded buffering of handshake data that needs to be
 * wrapped. {@link SecureNioChannel} must refuse to queue a second pending
 * handshake wrap and {@link SecureNio2Channel} must cap the number of queued
 * handshake wraps. Both must clear their state when a wrap is performed and
 * when the channel is reset for re-use.
 */
public class TestSecureNioChannelHandshakeWrap {

    private static final int NIO2_LIMIT = 100;

    private ServerSocketChannel server;
    private SocketChannel client;
    private SocketChannel accepted;

    private AsynchronousServerSocketChannel asyncServer;
    private AsynchronousSocketChannel asyncClient;
    private AsynchronousSocketChannel asyncAccepted;

    @After
    public void tearDown() {
        close(client);
        close(accepted);
        close(server);
        close(asyncClient);
        close(asyncAccepted);
        close(asyncServer);
    }


    // ---- SecureNioChannel (NIO) --------------------------------------------

    /*
     * When a second NEED_WRAP is reported while handshake data is still waiting
     * to be wrapped, SecureNioChannel.read(ByteBuffer) must fail rather than
     * keep buffering.
     */
    @Test
    public void testNioReadRejectsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = newNioChannelWithPendingOutbound();
        setField(channel, NioChannel.class, "sc", loopbackWithData());
        setField(channel, SecureNioChannel.class, "sslEngine", new NeedWrapSSLEngine());
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);

        ByteBuffer dst = ByteBuffer.allocate(8192);
        // First NEED_WRAP with outbound data pending is recorded
        channel.read(dst);
        Assert.assertTrue(isNioHandshakeWrapPending(channel));

        // Second NEED_WRAP while the first is still pending must be rejected
        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        try {
            channel.read(dst);
            Assert.fail("Expected IOException for pending handshake wrap");
        } catch (IOException ioe) {
            Assert.assertEquals(sm().getString("channel.nio.ssl.handshakeWrapPending"), ioe.getMessage());
        }
    }


    /*
     * Same attack through the scattering read.
     */
    @Test
    public void testNioScatteringReadRejectsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = newNioChannelWithPendingOutbound();
        setField(channel, NioChannel.class, "sc", loopbackWithData());
        setField(channel, SecureNioChannel.class, "sslEngine", new NeedWrapSSLEngine());
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);

        ByteBuffer[] dsts = new ByteBuffer[] { ByteBuffer.allocate(8192) };
        channel.read(dsts, 0, 1);
        Assert.assertTrue(isNioHandshakeWrapPending(channel));

        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        try {
            channel.read(dsts, 0, 1);
            Assert.fail("Expected IOException for pending handshake wrap");
        } catch (IOException ioe) {
            Assert.assertEquals(sm().getString("channel.nio.ssl.handshakeWrapPending"), ioe.getMessage());
        }
    }


    /*
     * Negative control: a single NEED_WRAP must not trigger the guard.
     */
    @Test
    public void testNioSingleNeedWrapDoesNotThrow() throws Exception {
        SecureNioChannel channel = newNioChannelWithPendingOutbound();
        setField(channel, NioChannel.class, "sc", loopbackWithData());
        // Engine reports NEED_WRAP once and FINISHED afterwards
        setField(channel, SecureNioChannel.class, "sslEngine", new NeedWrapSSLEngine(1, 0));
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);

        channel.read(ByteBuffer.allocate(8192));
        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        channel.read(ByteBuffer.allocate(8192));
    }


    /*
     * When there is no outbound data waiting to be written, the handshake data
     * is wrapped immediately and nothing is queued.
     */
    @Test
    public void testNioNeedWrapWithEmptyOutboundIsWrappedImmediately() throws Exception {
        SecureNioChannel channel = new SecureNioChannel(
                new SocketBufferHandler(8192, 8192, false), new NioSelectorPool(), new NioEndpoint());
        setField(channel, NioChannel.class, "sc", loopbackWithData());
        NeedWrapSSLEngine engine = new NeedWrapSSLEngine();
        setField(channel, SecureNioChannel.class, "sslEngine", engine);
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);
        drainNetOutBuffer(channel, SecureNioChannel.class);

        channel.read(ByteBuffer.allocate(8192));

        Assert.assertTrue("handshakeWrap() should have been performed", engine.getWrapCount() > 0);
        Assert.assertFalse(isNioHandshakeWrapPending(channel));

        // And it can happen again without error
        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        drainNetOutBuffer(channel, SecureNioChannel.class);
        channel.read(ByteBuffer.allocate(8192));
        Assert.assertEquals(2, engine.getWrapCount());
    }


    /*
     * A wrap of application data includes any pending handshake data so it
     * must clear the pending flag.
     */
    @Test
    public void testNioWriteClearsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = newNioChannelWithPendingOutbound();
        setField(channel, NioChannel.class, "sc", loopbackWithData());
        setField(channel, SecureNioChannel.class, "sslEngine", new NeedWrapSSLEngine());
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);

        ByteBuffer dst = ByteBuffer.allocate(8192);
        channel.read(dst);
        Assert.assertTrue(isNioHandshakeWrapPending(channel));

        drainNetOutBuffer(channel, SecureNioChannel.class);
        channel.write(ByteBuffer.allocate(16));
        Assert.assertFalse(isNioHandshakeWrapPending(channel));

        // A further NEED_WRAP is therefore allowed
        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        channel.read(dst);
    }


    /*
     * Same for the gathering write.
     */
    @Test
    public void testNioGatheringWriteClearsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = newNioChannelWithPendingOutbound();
        setField(channel, NioChannel.class, "sc", loopbackWithData());
        setField(channel, SecureNioChannel.class, "sslEngine", new NeedWrapSSLEngine());
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);

        ByteBuffer dst = ByteBuffer.allocate(8192);
        channel.read(dst);
        Assert.assertTrue(isNioHandshakeWrapPending(channel));

        drainNetOutBuffer(channel, SecureNioChannel.class);
        channel.write(new ByteBuffer[] { ByteBuffer.allocate(16) }, 0, 1);
        Assert.assertFalse(isNioHandshakeWrapPending(channel));

        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        channel.read(dst);
    }


    /*
     * A channel that is reset for re-use with a new connection must not carry
     * over the pending flag from the previous connection.
     */
    @Test
    public void testNioResetClearsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = newNioChannelWithPendingOutbound();
        setField(channel, NioChannel.class, "sc", loopbackWithData());
        setField(channel, SecureNioChannel.class, "sslEngine", new NeedWrapSSLEngine());
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);

        channel.read(ByteBuffer.allocate(8192));
        Assert.assertTrue(isNioHandshakeWrapPending(channel));

        channel.reset(accepted, null);
        Assert.assertFalse(isNioHandshakeWrapPending(channel));

        // The first NEED_WRAP on the "new" connection must be accepted
        setField(channel, SecureNioChannel.class, "sslEngine", new NeedWrapSSLEngine());
        setField(channel, SecureNioChannel.class, "handshakeComplete", Boolean.TRUE);
        client.write(ByteBuffer.wrap(new byte[] {9, 10, 11, 12}));
        channel.read(ByteBuffer.allocate(8192));
        Assert.assertTrue(isNioHandshakeWrapPending(channel));
    }


    // ---- SecureNio2Channel (NIO2) ------------------------------------------

    /*
     * An SSLEngine that keeps reporting NEED_WRAP must not be able to queue an
     * unbounded number of handshake wraps via the Future based read.
     */
    @Test
    public void testNio2FutureReadThrottlesHandshakeWrapQueue() throws Exception {
        // One byte consumed per unwrap() so a single read drives many NEED_WRAP
        // reports, as a flood of tiny key update records would.
        SecureNio2Channel channel = newNio2Channel(NIO2_LIMIT * 2);

        Future<Integer> future = channel.read(ByteBuffer.allocate(8192));
        try {
            future.get();
            Assert.fail("Expected ExecutionException once the wrap queue limit was exceeded");
        } catch (ExecutionException e) {
            assertQueueTooLong(e.getCause());
        }
    }


    /*
     * Same attack through the completion handler based read used by the NIO2
     * connector.
     */
    @Test
    public void testNio2AsyncReadThrottlesHandshakeWrapQueue() throws Exception {
        SecureNio2Channel channel = newNio2Channel(NIO2_LIMIT * 2);

        TesterCompletionHandler<Integer> handler = new TesterCompletionHandler<>();
        channel.read(ByteBuffer.allocate(8192), 0, TimeUnit.MILLISECONDS, null, handler);

        Assert.assertNull("Read should not complete successfully", handler.result);
        Assert.assertTrue("Unexpected failure: " + handler.failure,
                handler.failure instanceof ExecutionException);
        assertQueueTooLong(handler.failure.getCause());
    }


    /*
     * Same attack through the scattering completion handler based read.
     */
    @Test
    public void testNio2AsyncScatteringReadThrottlesHandshakeWrapQueue() throws Exception {
        SecureNio2Channel channel = newNio2Channel(NIO2_LIMIT * 2);

        TesterCompletionHandler<Long> handler = new TesterCompletionHandler<>();
        channel.read(new ByteBuffer[] { ByteBuffer.allocate(8192) }, 0, 1, 0, TimeUnit.MILLISECONDS,
                null, handler);

        Assert.assertNull("Read should not complete successfully", handler.result);
        Assert.assertTrue("Unexpected failure: " + handler.failure,
                handler.failure instanceof ExecutionException);
        assertQueueTooLong(handler.failure.getCause());
    }


    /*
     * Negative control: a number of NEED_WRAP reports below the limit must be
     * tolerated.
     */
    @Test
    public void testNio2ReadBelowLimitDoesNotThrow() throws Exception {
        int count = NIO2_LIMIT / 2;
        SecureNio2Channel channel = newNio2Channel(count);

        Integer read = channel.read(ByteBuffer.allocate(8192)).get();
        Assert.assertEquals(0, read.intValue());
        Assert.assertEquals(count, nio2QueueLength(channel));

        TesterCompletionHandler<Integer> handler = new TesterCompletionHandler<>();
        fillNetInBuffer(channel, 10);
        channel.read(ByteBuffer.allocate(8192), 0, TimeUnit.MILLISECONDS, null, handler);
        Assert.assertNull(handler.failure);
        Assert.assertEquals(Integer.valueOf(0), handler.result);
        Assert.assertEquals(count + 10, nio2QueueLength(channel));
    }


    /*
     * The counter must survive across reads, otherwise an attacker simply
     * spreads the NEED_WRAP reports over several network reads.
     */
    @Test
    public void testNio2WrapQueueAccumulatesAcrossReads() throws Exception {
        int perRead = (NIO2_LIMIT / 2) + 10;
        SecureNio2Channel channel = newNio2Channel(perRead);

        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, nio2QueueLength(channel));

        fillNetInBuffer(channel, perRead);
        try {
            channel.read(ByteBuffer.allocate(8192)).get();
            Assert.fail("Expected ExecutionException once the wrap queue limit was exceeded");
        } catch (ExecutionException e) {
            assertQueueTooLong(e.getCause());
        }
    }


    /*
     * A wrap flushes any queued handshake data, so the queue length must be
     * reset - a legitimate connection that re-keys many times over its life
     * must not be closed.
     */
    @Test
    public void testNio2WriteResetsQueueLength() throws Exception {
        int perRead = (NIO2_LIMIT / 2) + 10;
        SecureNio2Channel channel = newNio2Channel(perRead);
        setField(channel, Nio2Channel.class, "sc", asyncLoopback());

        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, nio2QueueLength(channel));

        // Drain the network output buffer so that wrap() is actually performed
        drainNetOutBuffer(channel, SecureNio2Channel.class);
        channel.write(ByteBuffer.allocate(16));
        Assert.assertEquals(0, nio2QueueLength(channel));

        // The same number of NEED_WRAP reports is therefore accepted again
        fillNetInBuffer(channel, perRead);
        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, nio2QueueLength(channel));
    }


    /*
     * A channel that is reset for re-use with a new connection must not carry
     * over the queue length from the previous connection.
     */
    @Test
    public void testNio2ResetClearsQueueLength() throws Exception {
        int perRead = (NIO2_LIMIT / 2) + 10;
        SecureNio2Channel channel = newNio2Channel(perRead);

        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, nio2QueueLength(channel));

        channel.reset(null, null);
        Assert.assertEquals(0, nio2QueueLength(channel));

        // The "new" connection starts with an empty queue
        setField(channel, SecureNio2Channel.class, "sslEngine", new NeedWrapSSLEngine(Integer.MAX_VALUE, 1));
        setField(channel, SecureNio2Channel.class, "handshakeComplete", Boolean.TRUE);
        fillNetInBuffer(channel, perRead);
        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, nio2QueueLength(channel));
    }


    @Test
    public void testNio2HasBoundedWrapQueueLimit() throws Exception {
        Field limit = SecureNio2Channel.class.getDeclaredField("HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT");
        limit.setAccessible(true);
        Assert.assertTrue(Modifier.isStatic(limit.getModifiers()));
        Assert.assertEquals(NIO2_LIMIT, limit.getInt(null));

        Field counter = SecureNio2Channel.class.getDeclaredField("handshakeWrapQueueLength");
        Assert.assertEquals(AtomicInteger.class, counter.getType());
        Assert.assertTrue(Modifier.isFinal(counter.getModifiers()));
    }


    @Test
    public void testMessagesResolve() {
        String pending = sm().getString("channel.nio.ssl.handshakeWrapPending");
        String tooLong = sm().getString("channel.nio.ssl.handshakeWrapQueueTooLong");
        Assert.assertNotNull(pending);
        Assert.assertNotNull(tooLong);
        Assert.assertFalse(pending.startsWith("Cannot find message"));
        Assert.assertFalse(tooLong.startsWith("Cannot find message"));
    }


    // ---- Helpers -----------------------------------------------------------

    private static StringManager sm() {
        return StringManager.getManager(SecureNioChannel.class);
    }


    private static void assertQueueTooLong(Throwable cause) {
        Assert.assertTrue("Unexpected cause: " + cause, cause instanceof IOException);
        Assert.assertEquals(sm().getString("channel.nio.ssl.handshakeWrapQueueTooLong"), cause.getMessage());
    }


    /*
     * A SecureNioChannel that always reports un-flushed outbound data so the
     * NEED_WRAP branch has to queue the handshake wrap.
     */
    private static SecureNioChannel newNioChannelWithPendingOutbound() {
        return new SecureNioChannel(
                new SocketBufferHandler(8192, 8192, false), new NioSelectorPool(), new NioEndpoint()) {
            @Override
            public int getOutboundRemaining() {
                return 1;
            }
        };
    }


    private static boolean isNioHandshakeWrapPending(SecureNioChannel channel) throws Exception {
        return ((Boolean) getField(channel, SecureNioChannel.class, "needHandshakeWrap")).booleanValue();
    }


    private static SecureNio2Channel newNio2Channel(int netInBytes) throws Exception {
        SecureNio2Channel channel =
                new SecureNio2Channel(new SocketBufferHandler(8192, 8192, false), new Nio2Endpoint());
        setField(channel, SecureNio2Channel.class, "sslEngine", new NeedWrapSSLEngine(Integer.MAX_VALUE, 1));
        setField(channel, SecureNio2Channel.class, "handshakeComplete", Boolean.TRUE);
        // Pre-filled network input means the reads unwrap without touching
        // the (absent) socket
        fillNetInBuffer(channel, netInBytes);
        return channel;
    }


    private static void fillNetInBuffer(SecureNio2Channel channel, int bytes) throws Exception {
        ByteBuffer netInBuffer = (ByteBuffer) getField(channel, SecureNio2Channel.class, "netInBuffer");
        for (int i = 0; i < bytes; i++) {
            netInBuffer.put((byte) i);
        }
    }


    private static int nio2QueueLength(SecureNio2Channel channel) throws Exception {
        return ((AtomicInteger) getField(channel, SecureNio2Channel.class, "handshakeWrapQueueLength")).get();
    }


    private static void drainNetOutBuffer(Object channel, Class<?> declaring) throws Exception {
        ByteBuffer netOutBuffer = (ByteBuffer) getField(channel, declaring, "netOutBuffer");
        netOutBuffer.position(netOutBuffer.limit());
    }


    private static void setField(Object target, Class<?> declaring, String name, Object value)
            throws Exception {
        Field f = declaring.getDeclaredField(name);
        f.setAccessible(true);
        f.set(target, value);
    }


    private static Object getField(Object target, Class<?> declaring, String name) throws Exception {
        Field f = declaring.getDeclaredField(name);
        f.setAccessible(true);
        return f.get(target);
    }


    /*
     * The read side of a blocking loopback pair, primed with some bytes so that
     * sc.read(netInBuffer) returns a positive value and the unwrap loop is
     * entered.
     */
    private SocketChannel loopbackWithData() throws IOException {
        server = ServerSocketChannel.open();
        server.socket().bind(new InetSocketAddress(InetAddress.getByName("localhost"), 0));
        client = SocketChannel.open(new InetSocketAddress(InetAddress.getByName("localhost"),
                server.socket().getLocalPort()));
        accepted = server.accept();
        accepted.configureBlocking(true);
        client.write(ByteBuffer.wrap(new byte[] {1, 2, 3, 4, 5, 6, 7, 8}));
        return accepted;
    }


    /*
     * A connected AsynchronousSocketChannel so the NIO2 write path has
     * somewhere to write to.
     */
    private AsynchronousSocketChannel asyncLoopback() throws Exception {
        asyncServer = AsynchronousServerSocketChannel.open();
        asyncServer.bind(new InetSocketAddress(InetAddress.getByName("localhost"), 0));
        asyncClient = AsynchronousSocketChannel.open();
        asyncClient.connect(asyncServer.getLocalAddress()).get();
        asyncAccepted = asyncServer.accept().get();
        return asyncAccepted;
    }


    private static void close(Closeable c) {
        if (c != null) {
            try {
                c.close();
            } catch (IOException ignore) {
                // Ignore
            }
        }
    }


    private static class TesterCompletionHandler<V> implements CompletionHandler<V, Object> {

        private volatile V result;
        private volatile Throwable failure;

        @Override
        public void completed(V result, Object attachment) {
            this.result = result;
        }

        @Override
        public void failed(Throwable exc, Object attachment) {
            this.failure = exc;
        }
    }


    /*
     * A minimal SSLEngine whose unwrap() consumes network input and reports
     * NEED_WRAP with an OK status for the first needWrapCount calls - the
     * condition CVE-2024-38286 exploits.
     */
    private static class NeedWrapSSLEngine extends SSLEngine {

        private final int needWrapCount;
        private final int bytesPerUnwrap;
        private int calls = 0;
        private int wrapCalls = 0;

        NeedWrapSSLEngine() {
            this(Integer.MAX_VALUE, 0);
        }

        /**
         * @param needWrapCount  number of unwrap() calls that report NEED_WRAP
         * @param bytesPerUnwrap bytes consumed per unwrap(), or zero to consume
         *                       everything that is available
         */
        NeedWrapSSLEngine(int needWrapCount, int bytesPerUnwrap) {
            this.needWrapCount = needWrapCount;
            this.bytesPerUnwrap = bytesPerUnwrap;
        }

        int getWrapCount() {
            return wrapCalls;
        }

        @Override
        public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length) {
            int consumed;
            if (bytesPerUnwrap > 0) {
                consumed = Math.min(bytesPerUnwrap, src.remaining());
            } else {
                consumed = src.remaining();
            }
            src.position(src.position() + consumed);
            HandshakeStatus hs = (++calls <= needWrapCount) ? HandshakeStatus.NEED_WRAP : HandshakeStatus.FINISHED;
            return new SSLEngineResult(Status.OK, hs, consumed, 0);
        }

        @Override
        public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst) {
            wrapCalls++;
            // Consume all the input so callers do not loop waiting for it
            int consumed = 0;
            for (int i = offset; i < offset + length; i++) {
                consumed += srcs[i].remaining();
                srcs[i].position(srcs[i].limit());
            }
            return new SSLEngineResult(Status.OK, HandshakeStatus.NOT_HANDSHAKING, consumed, 0);
        }

        @Override
        public SSLSession getSession() {
            return null;
        }

        @Override
        public void beginHandshake() {
        }

        @Override
        public void closeInbound() {
        }

        @Override
        public boolean isInboundDone() {
            return false;
        }

        @Override
        public void closeOutbound() {
        }

        @Override
        public boolean isOutboundDone() {
            return false;
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return new String[0];
        }

        @Override
        public String[] getEnabledCipherSuites() {
            return new String[0];
        }

        @Override
        public void setEnabledCipherSuites(String[] suites) {
        }

        @Override
        public String[] getSupportedProtocols() {
            return new String[0];
        }

        @Override
        public String[] getEnabledProtocols() {
            return new String[0];
        }

        @Override
        public void setEnabledProtocols(String[] protocols) {
        }

        @Override
        public Runnable getDelegatedTask() {
            return null;
        }

        @Override
        public HandshakeStatus getHandshakeStatus() {
            return HandshakeStatus.NOT_HANDSHAKING;
        }

        @Override
        public void setUseClientMode(boolean mode) {
        }

        @Override
        public boolean getUseClientMode() {
            return false;
        }

        @Override
        public void setNeedClientAuth(boolean need) {
        }

        @Override
        public boolean getNeedClientAuth() {
            return false;
        }

        @Override
        public void setWantClientAuth(boolean want) {
        }

        @Override
        public boolean getWantClientAuth() {
            return false;
        }

        @Override
        public void setEnableSessionCreation(boolean flag) {
        }

        @Override
        public boolean getEnableSessionCreation() {
            return false;
        }
    }
}
