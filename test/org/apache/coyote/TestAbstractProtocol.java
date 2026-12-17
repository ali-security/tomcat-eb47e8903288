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
package org.apache.coyote;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.CompletionHandler;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import org.junit.Assert;
import org.junit.Test;

import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.net.AbstractEndpoint.Handler.SocketState;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketBufferHandler;
import org.apache.tomcat.util.net.SocketEvent;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Tests for {@link AbstractProtocol.ConnectionHandler}.
 * <p>
 * The tests in this class target CVE-2021-43980 (a processor is recycled while
 * it is still being used). The connection handler has to take complete
 * ownership of the processor while it is processing so that a concurrent
 * {@link AbstractProtocol.ConnectionHandler#release(SocketWrapperBase)} - the
 * endpoint closing the connection from another thread - cannot recycle it.
 */
public class TestAbstractProtocol {

    /**
     * CVE-2021-43980: while a container thread is using a connection's
     * Processor, the endpoint closes that connection on another thread (e.g. the
     * Poller after a timeout or an error), which releases the Processor
     * associated with the connection. The container thread then releases the
     * same Processor when it finishes, so the Processor is added to the pool of
     * recycled processors twice and two connections end up sharing it.
     */
    @Test
    public void testProcessorNotSharedAfterConcurrentClose() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        final TesterSocketWrapper closedByEndpoint = new TesterSocketWrapper(endpoint);
        TesterProtocol protocol = new TesterProtocol(endpoint) {
            @Override
            protected Processor createProcessor() {
                return new TesterKeepAliveProcessor(closedByEndpoint);
            }
        };
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        // Closing a socket wrapper releases its Processor via the handler
        endpoint.setHandler(handler);

        Assert.assertEquals(SocketState.OPEN,
                handler.process(closedByEndpoint, SocketEvent.OPEN_READ));

        // Two new connections, both part way through a request
        TesterSocketWrapper wrapperA = new TesterSocketWrapper(endpoint);
        TesterSocketWrapper wrapperB = new TesterSocketWrapper(endpoint);
        Assert.assertEquals(SocketState.LONG, handler.process(wrapperA, SocketEvent.OPEN_READ));
        Assert.assertEquals(SocketState.LONG, handler.process(wrapperB, SocketEvent.OPEN_READ));

        Assert.assertNotNull(wrapperA.getCurrentProcessor());
        Assert.assertNotNull(wrapperB.getCurrentProcessor());
        Assert.assertNotSame("Two connections are sharing the same Processor (CVE-2021-43980)",
                wrapperA.getCurrentProcessor(), wrapperB.getCurrentProcessor());
    }


    /**
     * {@link SocketWrapperBase#takeCurrentProcessor()} returns the current
     * processor and clears it, so only one caller can ever release it.
     */
    @Test
    public void testTakeCurrentProcessor() throws Exception {
        TesterSocketWrapper wrapper = new TesterSocketWrapper(new NioEndpoint());
        Object processor = new Object();

        Assert.assertNull(wrapper.takeCurrentProcessor());

        wrapper.setCurrentProcessor(processor);
        Assert.assertSame(processor, wrapper.getCurrentProcessor());
        Assert.assertSame(processor, wrapper.takeCurrentProcessor());
        Assert.assertNull(wrapper.getCurrentProcessor());
        Assert.assertNull(wrapper.takeCurrentProcessor());
    }


    /**
     * A timeout event that turns out not to be required is a NO-OP. It must
     * leave the processor associated with the connection so that the next
     * event for the connection is processed by the same processor.
     */
    @Test
    public void testNoOpTimeoutKeepsProcessorAssociatedWithWrapper() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        TesterProtocol protocol = new TesterProtocol(endpoint);
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper(endpoint);

        // Neither async nor an upgrade so a timeout is not required
        Processor processor = new TesterKeepAliveProcessor(null);
        wrapper.setCurrentProcessor(processor);

        Assert.assertEquals(SocketState.OPEN, handler.process(wrapper, SocketEvent.TIMEOUT));

        Assert.assertSame(processor, wrapper.getCurrentProcessor());
    }


    /**
     * Stands in for {@code Http11Processor} for
     * {@link #testProcessorNotSharedAfterConcurrentClose()}. For one connection
     * the endpoint closes the socket while the request is being processed and
     * the request then completes (keep-alive). Any other connection is left part
     * way through a request so it keeps its Processor.
     */
    private static class TesterKeepAliveProcessor implements Processor {

        private final SocketWrapperBase<?> closeDuringProcessing;

        TesterKeepAliveProcessor(SocketWrapperBase<?> closeDuringProcessing) {
            this.closeDuringProcessing = closeDuringProcessing;
        }

        @Override
        public SocketState process(SocketWrapperBase<?> socketWrapper, SocketEvent status) {
            if (socketWrapper == closeDuringProcessing) {
                // In the real server this happens on another thread (e.g. the
                // Poller) while this thread is still using this Processor.
                socketWrapper.close();
                return SocketState.OPEN;
            }
            return SocketState.LONG;
        }

        @Override
        public UpgradeToken getUpgradeToken() {
            return null;
        }

        @Override
        public ByteBuffer getLeftoverInput() {
            return null;
        }

        @Override
        public void recycle() {
            // NO-OP
        }

        @Override
        public boolean isUpgrade() {
            // Must be false so that release() returns this processor to the
            // pool of recycled processors, as it does for Http11Processor.
            return false;
        }

        @Override
        public boolean isAsync() {
            return false;
        }

        @Override
        public void timeoutAsync(long now) {
            // NO-OP
        }

        @Override
        public Request getRequest() {
            return null;
        }

        @Override
        public void setSslSupport(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public boolean checkAsyncTimeoutGeneration() {
            return false;
        }
    }


    /**
     * Minimal {@link AbstractProtocol} for driving the connection handler
     * directly.
     */
    private static class TesterProtocol extends AbstractProtocol<NioChannel> {

        private static final Log log = LogFactory.getLog(TesterProtocol.class);

        TesterProtocol(NioEndpoint endpoint) {
            super(endpoint);
        }

        @Override
        protected UpgradeProtocol getUpgradeProtocol(String name) {
            return null;
        }

        @Override
        protected Processor createUpgradeProcessor(SocketWrapperBase<?> socket,
                UpgradeToken upgradeToken) {
            throw new IllegalStateException("An upgrade processor should not be required");
        }

        @Override
        protected Processor createProcessor() {
            throw new IllegalStateException("A new processor should not be required");
        }

        @Override
        protected UpgradeProtocol getNegotiatedProtocol(String name) {
            return null;
        }

        @Override
        protected Log getLog() {
            return log;
        }

        @Override
        protected String getNamePrefix() {
            return "tester";
        }

        @Override
        protected String getProtocolName() {
            return "Tester";
        }

        @Override
        public void addSslHostConfig(SSLHostConfig sslHostConfig) {
            // NO-OP
        }

        @Override
        public SSLHostConfig[] findSslHostConfigs() {
            return new SSLHostConfig[0];
        }

        @Override
        public void addUpgradeProtocol(UpgradeProtocol upgradeProtocol) {
            // NO-OP
        }

        @Override
        public UpgradeProtocol[] findUpgradeProtocols() {
            return new UpgradeProtocol[0];
        }
    }


    /**
     * Minimal {@link SocketWrapperBase} that provides a real
     * {@link SocketBufferHandler}.
     */
    private static class TesterSocketWrapper extends SocketWrapperBase<NioChannel> {

        TesterSocketWrapper(NioEndpoint endpoint) {
            super(null, endpoint);
            socketBufferHandler = new SocketBufferHandler(1024, 1024, false);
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
            return populateReadBuffer(b, off, len);
        }

        @Override
        public int read(boolean block, ByteBuffer to) throws IOException {
            return populateReadBuffer(to);
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return !socketBufferHandler.isReadBufferEmpty();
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
            // Discard
            from.position(from.limit());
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
        public SSLSupport getSslSupport() {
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
