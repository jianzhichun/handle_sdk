package cn.cdi.all.demo.service;

import javax.jws.WebParam;
import javax.jws.WebService;


@WebService(name = "HandleSearchService", targetNamespace = "http://service.handleSearch.cdi.cn/")
public interface HandleSearchService {

	public String searchData(@WebParam(name = "queryPoint") String[] queryPoint,
                             @WebParam(name = "queryValue") String[] queryValue,
                             @WebParam(name = "queryRelation") String[] queryRelation,
                             @WebParam(name = "metedataStandard") String metedataStandard,
                             @WebParam(name = "start") int start);

}
