package com.example;

import com.fasterxml.jackson.databind.ObjectMapper;

public class App {

    public ObjectMapper createMapper() {
        return new ObjectMapper();
    }
}