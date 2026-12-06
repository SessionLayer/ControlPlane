package io.sessionlayer.controlplane.web;

import io.sessionlayer.controlplane.breakglass.BreakglassCredentialService.InvalidBreakglassException;
import java.net.URI;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice(assignableTypes = BreakglassController.class)
class BreakglassExceptionHandler {

	@ExceptionHandler(InvalidBreakglassException.class)
	ResponseEntity<ProblemDetail> onInvalidRequest(InvalidBreakglassException failure) {
		ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, failure.getMessage());
		problem.setType(URI.create("about:blank"));
		return ResponseEntity.badRequest().contentType(MediaType.APPLICATION_PROBLEM_JSON).body(problem);
	}
}
