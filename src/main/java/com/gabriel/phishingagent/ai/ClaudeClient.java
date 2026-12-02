package com.gabriel.phishingagent.ai;

import dev.langchain4j.data.message.ChatMessage;
import dev.langchain4j.data.message.SystemMessage;
import dev.langchain4j.data.message.UserMessage;
import dev.langchain4j.model.chat.ChatModel;
import dev.langchain4j.model.chat.response.ChatResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.List;

/*
 The only class that talks to Claude. Kept separate so tests can mock it:
 tests never call the real API, never cost money and never depend on the network.
 */
@Component
public class ClaudeClient {

    private final ChatModel chatModel;
    private final String modelName;

    public ClaudeClient(ChatModel chatModel, @Value("${app.ai.model}") String modelName) {
        this.chatModel = chatModel;
        this.modelName = modelName;
    }

    /*
     systemPrompt: our rules, trusted text written by us.
     userMessage: the base decision and the evidence; contains text written by the attacker.
     */
    public String complete(String systemPrompt, String userMessage) {
        List<ChatMessage> messages = List.of(SystemMessage.from(systemPrompt), UserMessage.from(userMessage));
        ChatResponse response = chatModel.chat(messages);
        return response.aiMessage().text();
    }

    public String modelName() {
        return modelName;
    }
}