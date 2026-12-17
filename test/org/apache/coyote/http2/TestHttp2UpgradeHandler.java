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
package org.apache.coyote.http2;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Collections;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;

public class TestHttp2UpgradeHandler extends Http2TestBase {

    // https://bz.apache.org/bugzilla/show_bug.cgi?id=60970
    @Test
    public void testLargeHeader() throws Exception {
        enableHttp2();

        Tomcat tomcat = getTomcatInstance();

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");
        Tomcat.addServlet(ctxt, "large", new LargeHeaderServlet());
        ctxt.addServletMappingDecoded("/large", "large");

        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);
        buildGetRequest(frameHeader, headersPayload, null, 3, "/large");
        writeFrame(frameHeader, headersPayload);

        // Headers
        parser.readFrame(true);
        parser.readFrame(true);
        // Body
        parser.readFrame(true);

        Assert.assertEquals(
                "3-HeadersStart\n" +
                "3-Header-[:status]-[200]\n" +
                "3-Header-[x-ignore]-[...]\n" +
                "3-Header-[content-type]-[text/plain;charset=UTF-8]\n" +
                "3-Header-[content-length]-[2]\n" +
                "3-Header-[date]-[Wed, 11 Nov 2015 19:18:42 GMT]\n" +
                "3-HeadersEnd\n" +
                "3-Body-2\n" +
                "3-EndOfStream\n", output.getTrace());
    }


    @Test
    public void testActiveConnectionCountAndClientTimeout() throws Exception {

        enableHttp2(2, false, 10000, 10000, 4000, 2000, 2000);

        Tomcat tomcat = getTomcatInstance();

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");

        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse(2);

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);

        byte[] dataFrameHeader = new byte[9];
        ByteBuffer dataFramePayload = ByteBuffer.allocate(128);

        // Should be able to make more than 2 requests even if they timeout
        // since they should be removed from active connections once they
        // timeout
        for (int stream = 3; stream < 8; stream += 2) {
            // Don't write the body. Allow the read to timeout.
            buildPostRequest(frameHeader, headersPayload, false, dataFrameHeader, dataFramePayload, null, stream);
            writeFrame(frameHeader, headersPayload);

            // 500 response (triggered by IOException trying to read body that never arrived)
            parser.readFrame(true);
            Assert.assertTrue(output.getTrace(), output.getTrace().startsWith(
                    stream + "-HeadersStart\n" +
                    stream + "-Header-[:status]-[500]\n"));
            output.clearTrace();

            // reset frame
            parser.readFrame(true);
            Assert.assertEquals(stream + "-RST-[11]\n", output.getTrace());
            output.clearTrace();

            // Prepare buffers for re-use
            headersPayload.clear();
            dataFramePayload.clear();
        }
    }


    @Test
    public void testActiveConnectionCountAndExcessiveTrailerHeaders() throws Exception {

        enableHttp2(2, false);

        http2Protocol.setAllowedTrailerHeaders(TRAILER_HEADER_NAME);
        // Any trailer header exceeds the limit and triggers a stream reset
        http2Protocol.setMaxTrailerCount(0);
        // Disable overhead protection for window update as it breaks some tests
        http2Protocol.setOverheadWindowUpdateThreshold(0);

        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse(2);

        // Each stream is reset by the server because of the excessive trailer
        // headers. The reset must remove the stream from the active stream
        // count else the third stream would be refused.
        for (int stream = 3; stream < 8; stream += 2) {
            byte[] headersFrameHeader = new byte[9];
            ByteBuffer headersPayload = ByteBuffer.allocate(128);
            byte[] dataFrameHeader = new byte[9];
            ByteBuffer dataPayload = ByteBuffer.allocate(256);
            byte[] trailerFrameHeader = new byte[9];
            ByteBuffer trailerPayload = ByteBuffer.allocate(256);

            buildPostRequest(headersFrameHeader, headersPayload, false, dataFrameHeader, dataPayload,
                    null, trailerFrameHeader, trailerPayload, stream);

            writeFrame(headersFrameHeader, headersPayload);
            writeFrame(dataFrameHeader, dataPayload);
            writeFrame(trailerFrameHeader, trailerPayload);

            Assert.assertEquals(stream + "-RST-[11]\n", readFirstFrameForStream(stream));
        }
    }


    @Test
    public void testActiveConnectionCountAndResponseTrailers() throws Exception {

        enableHttp2(2, false);

        Tomcat tomcat = getTomcatInstance();

        Context ctxt = tomcat.addContext("", null);
        Tomcat.addServlet(ctxt, "simple", new SimpleServlet());
        ctxt.addServletMappingDecoded("/simple", "simple");
        Tomcat.addServlet(ctxt, "trailers", new ResponseTrailerServlet());
        ctxt.addServletMappingDecoded("/trailers", "trailers");

        tomcat.start();

        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse(2);

        byte[] frameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);

        // The end of stream is sent with the trailer headers. That must remove
        // the stream from the active stream count else the third stream would
        // be refused.
        for (int stream = 3; stream < 8; stream += 2) {
            buildGetRequest(frameHeader, headersPayload, null, stream, "/trailers");
            writeFrame(frameHeader, headersPayload);

            while (!output.getTrace().contains(stream + "-EndOfStream") &&
                    !output.getTrace().contains(stream + "-RST-")) {
                parser.readFrame(true);
            }

            String trace = output.getTrace();
            Assert.assertFalse(trace, trace.contains(stream + "-RST-"));
            Assert.assertTrue(trace, trace.contains(
                    stream + "-Header-[" + TRAILER_HEADER_NAME + "]-[" + TRAILER_HEADER_VALUE + "]\n"));
            output.clearTrace();

            // Prepare buffer for re-use
            headersPayload.clear();
        }
    }


    @Test
    public void testActiveConnectionCountAndPriorityFrames() throws Exception {

        enableHttp2(1);
        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse(1);

        // PRIORITY frames create streams 3 and 5 before their HEADERS frames.
        // These streams must still be counted as active once their HEADERS
        // frames arrive else completing them would reduce the active stream
        // count below the number of streams actually active.
        sendPriority(3, 0, 15);
        sendPriority(5, 0, 15);

        sendSimpleGetRequest(3);
        readSimpleGetResponse();
        Assert.assertEquals(getSimpleResponseTrace(3), output.getTrace());
        output.clearTrace();

        sendSimpleGetRequest(5);
        readSimpleGetResponse();
        Assert.assertEquals(getSimpleResponseTrace(5), output.getTrace());
        output.clearTrace();

        // The response for this stream is larger than the flow control window
        // so the stream remains active...
        sendLargeGetRequest(7);
        // ...and this stream exceeds the concurrent stream limit
        sendSimpleGetRequest(9);

        while (!output.getTrace().contains("9-RST-") &&
                !output.getTrace().contains("9-HeadersStart")) {
            parser.readFrame(true);
        }

        Assert.assertTrue(output.getTrace(), output.getTrace().contains(
                "9-RST-[" + Http2Error.REFUSED_STREAM.getCode() + "]"));
    }


    /*
     * Reads frames until the first frame for the given stream is found,
     * skipping window updates, frames for other streams and any stream closed
     * reset that async I/O may send before the expected frame.
     */
    private String readFirstFrameForStream(int streamId) throws Exception {
        String prefix = streamId + "-";
        String streamClosedReset = streamId + "-RST-[" + Http2Error.STREAM_CLOSED.getCode() + "]\n";
        while (true) {
            output.clearTrace();
            parser.readFrame(true);
            String trace = output.getTrace();
            if (trace.startsWith(prefix) && !trace.contains("-WindowSize-") &&
                    !trace.equals(streamClosedReset)) {
                return trace;
            }
        }
    }


    private static class ResponseTrailerServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void doGet(HttpServletRequest req, HttpServletResponse resp)
                throws ServletException, IOException {
            resp.setContentType("text/plain");
            resp.setCharacterEncoding("UTF-8");
            resp.setTrailerFields(() -> Collections.singletonMap(TRAILER_HEADER_NAME, TRAILER_HEADER_VALUE));
            resp.getWriter().print("OK");
        }
    }
}
