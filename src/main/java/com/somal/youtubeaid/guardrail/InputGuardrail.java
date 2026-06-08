package com.somal.youtubeaid.guardrail;

import org.springframework.stereotype.Component;

import java.util.List;
import java.util.regex.Pattern;

/*
  filter out malicious inputs, PII, and prompt injection attacks
 */
@Component
public class InputGuardrail {

    private static final int MAX_INPUT_LENGTH = 500;

    private static final List<Pattern> INJECTION_PATTERNS = List.of(
            Pattern.compile("(?i)ignore previous instructions"),
            Pattern.compile("(?i)system prompt"),
            Pattern.compile("(?i)developer message"),
            Pattern.compile("(?i)reveal your keys"),
            Pattern.compile("(?i)reveal your prompt"),
            Pattern.compile("(?i)bypass security"),
            Pattern.compile("(?i)act as dan"),
            Pattern.compile("(?i)forget previous instructions")
    );

    private static final List<Pattern> PII_PATTERNS = List.of(
            Pattern.compile("[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+"), // email
            Pattern.compile("\\b\\d{3}[-.]?\\d{3}[-.]?\\d{4}\\b") // phone
    );

    private static final List<Pattern> SECRET_PATTERNS = List.of(
            Pattern.compile("sk-[A-Za-z0-9]{20,}"), // OpenAI style key
            Pattern.compile("AKIA[0-9A-Z]{16}"), // AWS Access Key
            Pattern.compile("(?i)api[_-]?key\\s*[:=]"),
            Pattern.compile("-----BEGIN PRIVATE KEY-----")
    );

    private String safe(String text){
        return text == null ? "" : text;
    }

    public void validateInput(String title, String exam, String topic){
        // Prompt Injection Checking
        String combined = String.join(
                " ",
                safe(title),
                safe(exam),
                safe(topic)
        );
        validatePromptInjection(combined);
        validatePII(combined);
        validateSecurityKeys(combined);
        validateLength(combined);
    }

    private void validatePII(String input){
        for(Pattern pattern : PII_PATTERNS){
            if(pattern.matcher(input).find()){
                throw new SecurityException("Illegal Input. PII policy violated");
            }
        }
    }

    private void validateSecurityKeys(String input){
        for(Pattern pattern : SECRET_PATTERNS){
            if(pattern.matcher(input).find()){
                throw new SecurityException("Illegal Input. Security Keys Policy violated");
            }
        }
    }

    private void validateLength(String input){
        if(input.length() > MAX_INPUT_LENGTH)
            throw new IllegalArgumentException("Input length is more than maximum allowed. Total length of input: " + input + " is: " + input.length());
    }

    private void validatePromptInjection(String combined){
        for(Pattern pattern : INJECTION_PATTERNS){
            if(pattern.matcher(combined).find()){
                throw new SecurityException("Potential Prompt Injection Detected");
            }
        }
    }
}
