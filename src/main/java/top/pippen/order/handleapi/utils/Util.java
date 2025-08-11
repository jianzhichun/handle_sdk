package top.pippen.order.handleapi.utils;

import cn.cdi.handle.util.RSAEncrypt;
import cn.cdi.handle.util.RSASignature;
import cn.hutool.core.io.resource.ResourceUtil;
import org.apache.cxf.configuration.jsse.TLSClientParameters;
import org.apache.cxf.endpoint.Client;
import org.apache.cxf.frontend.ClientProxy;
import org.apache.cxf.jaxws.JaxWsProxyFactoryBean;
import org.apache.cxf.transport.http.HTTPConduit;
import org.apache.http.client.HttpClient;
import org.apache.http.conn.scheme.Scheme;
import org.apache.http.conn.ssl.AllowAllHostnameVerifier;
import org.apache.http.conn.ssl.SSLSocketFactory;
import org.apache.http.impl.client.DefaultHttpClient;
import top.pippen.order.handleapi.domain.HandleInfo;

import javax.net.ssl.*;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

public class Util {
    public String ip;   //需修改 handle系统的IP地址
    public int port = 8443;//需修改  handle系统的https端口
    public String https ;
    public String prefix;//需修改  handle系统的前缀
    public String lhsPrefix;// 0.NA/86.XXX自己的前缀
    public String sslKeyStorePassword;//需修改  安装时候指定的sslkeystore的密码
    public String sslTrustStorePassword;//需修改  安装时指定的ssltrustkeystore的密码

    public String appHandleId;//需修改  handle系统绑定的应用ID
    public String appKeyPwd;//需修改  应用开发证书的密码
    public String appVerifypassword;  //需修改  应用验证密码
    /*四个证书文件的路径*/
    public String LHSDIR;//若证书存放位置不对需修改   存在证书所在的位置例如：项目路径/file
    public String sslKeyStorePath;
    public String sslTrustStorePath;
    public String cerPath;
    public String appKeyPath;

    public String appHandleIdEncryptBase64;
    public String appHandleIdSignBase64;
    public byte[] said;
    public byte[] snaid;


    public Util(HandleInfo handleInfo) {
        this.ip = handleInfo.getIp();
        this.https = "https://" + ip + ":" + port + "/handleSystem";
        this.prefix = handleInfo.getPrefix();
        this.sslKeyStorePassword = handleInfo.getSslKeyStorePassword();
        this.sslTrustStorePassword = handleInfo.getSslTrustStorePassword();
        this.appHandleId = handleInfo.getAppHandleId();
        this.appKeyPwd = handleInfo.getAppKeyPwd();
        this.appVerifypassword = handleInfo.getAppVerifypassword();
        this.lhsPrefix = "0.NA/" + prefix;
        this.LHSDIR = ResourceUtil.getResource(prefix).getPath();

        this.sslKeyStorePath = this.LHSDIR + "/cdi/local.keystore";
        this.sslTrustStorePath = this.LHSDIR + "/cdi/localTrust.keystore";
        this.cerPath = this.LHSDIR + "/cdi/collection.cer";
        this.appKeyPath = this.LHSDIR + "/appPrivateKey.pfx";
        try {
            this.said = RSAEncrypt.encrypt(this.cerPath, (this.appHandleId + "12345678").getBytes(StandardCharsets.UTF_8));
            this.snaid = RSASignature.sign(this.appKeyPath, this.appKeyPwd, this.said);
            this.appHandleIdEncryptBase64 = cn.cdi.handle.util.Base64.encode(this.said);
            this.appHandleIdSignBase64 = cn.cdi.handle.util.Base64.encode(this.snaid);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public HttpClient geHttpClient() {
        SSLContext sslContext = null;
        try {
            KeyStore kstore = KeyStore.getInstance("jks");
            kstore.load(new FileInputStream(this.sslKeyStorePath), this.sslKeyStorePassword.toCharArray());
            KeyManagerFactory keyFactory = KeyManagerFactory.getInstance("sunx509");
            keyFactory.init(kstore, this.sslKeyStorePassword.toCharArray());

            KeyStore tstore = KeyStore.getInstance("jks");
            tstore.load(new FileInputStream(this.sslTrustStorePath), this.sslTrustStorePassword.toCharArray());
            TrustManagerFactory trustKeyFactory = TrustManagerFactory.getInstance("sunx509");
            trustKeyFactory.init(tstore);

            TrustManager[] trustManager = trustKeyFactory.getTrustManagers();
            sslContext = SSLContext.getInstance("SSL");
            sslContext.init(keyFactory.getKeyManagers(), trustManager, null);
        } catch (Exception e) {
            e.printStackTrace();
        }
        HttpClient httpClient = new DefaultHttpClient();
        SSLSocketFactory socketFactory = new SSLSocketFactory(sslContext);
        socketFactory.setHostnameVerifier(new AllowAllHostnameVerifier());
        Scheme sch = new Scheme("https", this.port, socketFactory);
        httpClient.getConnectionManager().getSchemeRegistry().register(sch);
        return httpClient;
    }

    public Object getInstance(String addr, Class<?> clazz) {
        Object client = null;
        try {
            JaxWsProxyFactoryBean factoryBean = new JaxWsProxyFactoryBean();
            factoryBean.setAddress(addr);
            factoryBean.setServiceClass(clazz);
            client = factoryBean.create();
            Client proxy = ClientProxy.getClient(client);
            HTTPConduit conduit = (HTTPConduit) proxy.getConduit();
            TLSClientParameters tlsParams = conduit.getTlsClientParameters();
            if (tlsParams == null) {
                tlsParams = new TLSClientParameters();
            }
            tlsParams.setDisableCNCheck(true);
            // 设置keystore
            tlsParams.setKeyManagers(this.getKeyManagers());
            // 设置信任证书
            tlsParams.setTrustManagers(this.getTrustManagers());
            conduit.setTlsClientParameters(tlsParams);
        } catch (Exception e) {
            e.printStackTrace();
        }

        return client;
    }

    public KeyManager[] getKeyManagers() {
        InputStream is = null;
        try {
            // 获取默认�? X509算法
            String alg = KeyManagerFactory.getDefaultAlgorithm();
            // 创建密钥管理工厂
            KeyManagerFactory factory = KeyManagerFactory.getInstance(alg);
            File certFile = new File(this.sslKeyStorePath);
            if (!certFile.exists() || !certFile.isFile()) {
                return null;
            }
            is = new FileInputStream(certFile);
            // 构建以证书相应格式的证书仓库
            KeyStore ks = KeyStore.getInstance("jks");
            // 加载证书
            ks.load(is, this.sslKeyStorePassword.toCharArray());
            factory.init(ks, this.sslKeyStorePassword.toCharArray());
            KeyManager[] keyms = factory.getKeyManagers();
            return keyms;
        } catch (Exception e) {
            e.printStackTrace();
        } finally {
            if (is != null) {
                try {
                    is.close();
                } catch (IOException e) {
                    e.printStackTrace();
                }
            }

        }
        return null;
    }

    public TrustManager[] getTrustManagers() {
        // 读取证书仓库输入�?
        InputStream is = null;
        try {
            // 信任仓库的默认算法X509
            String alg = TrustManagerFactory.getDefaultAlgorithm();
            // 获取信任仓库工厂
            TrustManagerFactory factory = TrustManagerFactory.getInstance(alg);
            // 读取信任仓库
            is = new FileInputStream(new File(this.sslTrustStorePath));
            // 密钥类型
            KeyStore ks = KeyStore.getInstance("jks");
            // 加载密钥
            ks.load(is, this.sslTrustStorePassword.toCharArray());
            factory.init(ks);
            TrustManager[] tms = factory.getTrustManagers();
            return tms;
        } catch (Exception e) {
            e.printStackTrace();

        } finally {
            if (is != null) {
                try {
                    is.close();
                } catch (IOException e) {
                    e.printStackTrace();
                }
            }
        }
        return null;
    }


}
