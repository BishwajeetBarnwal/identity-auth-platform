package com.bishwajeet.identity.orders.ratelimit;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class RateLimitFilterTest {

    private final AtomicLong nanos = new AtomicLong(0);
    private final RateLimitFilter filter = new RateLimitFilter(new RateLimitProperties(2, 1.0), nanos::get);

    @Test
    void allowsBurstThenReturns429WithRetryAfter() throws Exception {
        assertThat(call().getStatus()).isEqualTo(200);
        assertThat(call().getStatus()).isEqualTo(200);

        MockHttpServletResponse limited = call();
        assertThat(limited.getStatus()).isEqualTo(429);
        assertThat(limited.getHeader("Retry-After")).isEqualTo("1");
    }

    @Test
    void refillsOverTime() throws Exception {
        call();
        call();
        assertThat(call().getStatus()).isEqualTo(429);

        nanos.addAndGet(1_000_000_000L); // one second later -> one token back
        assertThat(call().getStatus()).isEqualTo(200);
    }

    @Test
    void actuatorIsNeverLimited() throws Exception {
        for (int i = 0; i < 5; i++) {
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/actuator/health");
            MockHttpServletResponse response = new MockHttpServletResponse();
            filter.doFilter(request, response, new MockFilterChain());
            assertThat(response.getStatus()).isEqualTo(200);
        }
    }

    private MockHttpServletResponse call() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/orders/mine");
        request.setRemoteAddr("10.0.0.7");
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());
        return response;
    }
}
