package com.gabriel.phishingagent.controller;

import com.gabriel.phishingagent.dto.AnalysisDetailResponse;
import com.gabriel.phishingagent.dto.AnalysisSummaryResponse;
import com.gabriel.phishingagent.dto.PageResponse;
import com.gabriel.phishingagent.service.AnalysisQueryService;
import com.gabriel.phishingagent.service.EmailAnalysisService;

import lombok.RequiredArgsConstructor;

import java.io.IOException;
import java.net.URI;

import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/analyses")
@RequiredArgsConstructor
public class AnalysisController {

    private final AnalysisQueryService analysisQueryService;
    private final EmailAnalysisService emailAnalysisService;

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<AnalysisDetailResponse> analyze(@RequestParam("file") MultipartFile file) throws IOException {
        AnalysisDetailResponse result = emailAnalysisService.analyze(file.getOriginalFilename(), file.getBytes());
        return ResponseEntity.created(URI.create("/api/analyses/" + result.id())).body(result);
    }

    @GetMapping
    public PageResponse<AnalysisSummaryResponse> listHistory(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        return analysisQueryService.listHistory(page, size);
    }

    @GetMapping("/{id}")
    public AnalysisDetailResponse getDetail(@PathVariable Long id) {
        return analysisQueryService.getDetail(id);
    }
}