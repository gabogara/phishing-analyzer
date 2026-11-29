package com.gabriel.phishingagent.service;

/*
 A tool run that produced a Java object: the stored tool_call plus the object itself.
 value is null when the tool failed.
 */
public record ToolRun<T>(ToolCallResult call, T value) {

    public boolean succeeded() {
        return call.success();
    }
}