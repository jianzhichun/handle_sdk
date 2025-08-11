/*
 * Copyright 2013-2018 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package top.pippen.order.handleapi.demos.web;

import cn.hutool.json.JSONObject;
import cn.hutool.json.XML;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import top.pippen.order.handleapi.service.HandleParseService;
import top.pippen.order.handleapi.utils.Util;

import javax.annotation.Resource;
import java.util.Map;

/**
 * @author <a href="mailto:chenxilzx1@gmail.com">theonefx</a>
 */
@RestController
public class BasicController {

    @Resource
    private Map<String, Util> handleInfoMap;

    @RequestMapping("/parse")
    public ResponseEntity<JSONObject> parse(@RequestParam(name = "prefix", defaultValue = "86.1009.24") String prefix) {
        Util handleInfo = handleInfoMap.get(prefix);
        String url = handleInfo.https + "/service/HandleParseService?wsdl";
        HandleParseService handleParseService = (HandleParseService) handleInfo.getInstance(url, HandleParseService.class);
        String[] handleId = {"86.1009.24/book03"};
        String isAuthentication = "0";
        String result = handleParseService.handleParse(handleId,isAuthentication);
        JSONObject jsonObject = XML.toJSONObject(result);
        return new ResponseEntity<>(jsonObject, HttpStatus.OK);
    }


}
