package reach

import (
	"slices"
	"strings"
)

// pythonNames: the modules a PyPI package installs, where they aren't its name
// with underscores. Read from the packages' wheels (pycrypto's, python-ldap's
// and ansible's from their source archives), not from memory.
var pythonNames = map[string][]string{
	"ansible": {"ansible", "ansible_collections"}, "ansible-core": {"ansible"}, "attrs": {"attr", "attrs"},
	"azure-identity": {"azure.identity"}, "azure-storage-blob": {"azure.storage.blob"},
	"beautifulsoup4": {"bs4"}, "black": {"black", "blackd", "blib2to3"}, "configobj": {"configobj", "validate"}, "cx-oracle": {"cx_Oracle"},
	"django-allauth": {"allauth"}, "django-cors-headers": {"corsheaders"}, "django-debug-toolbar": {"debug_toolbar"},
	"django-filter": {"django_filters"}, "djangorestframework": {"rest_framework"}, "dnspython": {"dns"}, "gitpython": {"git"},
	"google-auth": {"google.auth", "google.oauth2"}, "google-cloud-storage": {"google.cloud.storage"},
	"graphql-core": {"graphql"}, "grpcio": {"grpc"}, "haystack-ai": {"haystack"}, "ipython": {"IPython"}, "m2crypto": {"M2Crypto"},
	"matplotlib": {"matplotlib", "mpl_toolkits", "pylab"}, "mercurial": {"mercurial", "hgext", "hgdemandimport"},
	"mysql-connector-python": {"mysql"}, "mysqlclient": {"MySQLdb"}, "octoprint": {"octoprint", "octoprint_client", "octoprint_setuptools"},
	"opencv-contrib-python": {"cv2"}, "opencv-python": {"cv2"}, "opencv-python-headless": {"cv2"}, "pdfminer-six": {"pdfminer"},
	"pillow": {"PIL"}, "pillow-heif": {"pillow_heif"}, "protobuf": {"google.protobuf"}, "psycopg2-binary": {"psycopg2"},
	"pycrypto": {"Crypto"}, "pycryptodome": {"Crypto"}, "pycryptodomex": {"Cryptodome"}, "pyinstaller": {"PyInstaller"}, "pyjwt": {"jwt"},
	"pyload-ng": {"pyload"}, "pymongo": {"pymongo", "bson", "gridfs"}, "pynacl": {"nacl"}, "pyopenssl": {"OpenSSL"}, "pypdf2": {"PyPDF2"},
	"pysaml2": {"saml2"}, "python-dateutil": {"dateutil"}, "python-docx": {"docx"}, "python-dotenv": {"dotenv"}, "python-jose": {"jose"},
	"python-ldap": {"ldap", "ldif", "ldapurl", "slapdtest"}, "python-multipart": {"multipart", "python_multipart"}, "python3-saml": {"onelogin"},
	"pyyaml": {"yaml", "_yaml"}, "pyzmq": {"zmq"}, "restrictedpython": {"RestrictedPython"}, "scikit-learn": {"sklearn"},
	"setuptools": {"setuptools", "pkg_resources", "_distutils_hack"}, "snowflake-connector-python": {"snowflake.connector"},
	"strawberry-graphql": {"strawberry"}, "sympy": {"sympy", "isympy"}, "websocket-client": {"websocket"}, "zope-interface": {"zope.interface"},
}

// pythonSame install one module, their own name. For any other package the
// name is only a guess: good enough to say imported, not to say it isn't.
var pythonSame = strings.Fields(`
accelerate aiohttp-session aiosmtpd asyncssh authlib bleach bottle cherrypy cookiecutter deepdiff diffusers distributed django
docker dulwich ecdsa elasticsearch fabric falcon fastapi feedparser flask flask-admin flask-appbuilder flask-caching flask-cors
flask-login flask-restx flask-security geopandas graphene httplib2 imageio impacket jsonpickle jupyter-server jupyterlab jwcrypto keras
kubernetes langchain langchain-community langchain-core langchain-experimental ldap3 lief mcp mistune mlflow moviepy nbconvert
networkx nltk notebook oauthlib onnx openai pandas picklescan pyasn1 pypdf pymysql pyramid pytesseract python-jwt reportlab requests
requests-oauthlib rq rsa sanic scapy scrapy selenium sentry-sdk shapely starlette streamlit tablib textract tornado transformers trytond
tuf twisted untangle virtualenv wandb weasyprint websockets whoosh xmltodict youtube-dl yt-dlp`)

// pythonImplicit are used without the project importing them: servers and
// tools started from the outside, and what other packages pick up when it is
// installed (Django's ImageField needs Pillow, PyJWT's RS256 cryptography).
var pythonImplicit = strings.Fields(`
ansible ansible-core attrs black cx-oracle grpcio ipython matplotlib mercurial mysql-connector-python mysqlclient octoprint
pillow pillow-heif protobuf psycopg2-binary pycryptodome pycryptodomex pyinstaller pymongo pymysql pynacl pyopenssl python-dotenv
python-multipart pyyaml scikit-learn setuptools tornado websockets websocket-client docker elasticsearch jupyterlab notebook
jupyter-server nbconvert starlette virtualenv pyasn1 keras accelerate ecdsa rsa pyzmq imageio azure-identity google-auth networkx
python-dateutil python-ldap dnspython django-debug-toolbar opencv-python opencv-python-headless opencv-contrib-python onnx`)

// pythonModules returns the modules to look for, for a normalized name.
func pythonModules(name string) []string {
	if m, ok := pythonNames[name]; ok {
		return m
	}
	return []string{strings.ReplaceAll(name, "-", "_")}
}

// pythonKnown: whether no import of its modules means that the project
// doesn't use the package.
func pythonKnown(name string) bool {
	if slices.Contains(pythonImplicit, name) {
		return false
	}
	_, ok := pythonNames[name]
	return ok || slices.Contains(pythonSame, name)
}
